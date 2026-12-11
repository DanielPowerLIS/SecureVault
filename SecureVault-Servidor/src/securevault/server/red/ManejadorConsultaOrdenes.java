/**
 *
 * @author daniel
 */
package securevault.server.red;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.DocumentosRespaldo;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.protocolo.CamposOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.datos.repository.OrdenRepository;
import securevault.server.seguridad.ServicioBitacora;
import securevault.server.seguridad.ServicioTokenHmac;
import securevault.server.seguridad.Token;

 public final class ManejadorConsultaOrdenes implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorConsultaOrdenes.class.getName());
    private static final Set<String> CAMPOS_LISTA = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(Mensaje.CAMPO_TOKEN,
                    CamposOrden.CAMPO_FOLIO_POSTERIOR, CamposOrden.CAMPO_LIMITE)));
    private static final Set<String> CAMPOS_DETALLE = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    Mensaje.CAMPO_TOKEN, CamposOrden.CAMPO_ORDEN_ID)));

    private final ServicioTokenHmac tokens;
    private final OrdenRepository ordenes;
    private final ServicioBitacora bitacora;

    public ManejadorConsultaOrdenes(
            ServicioTokenHmac tokens,
            OrdenRepository ordenes,
            ServicioBitacora bitacora) {
        this.tokens = Objects.requireNonNull(tokens);
        this.ordenes = Objects.requireNonNull(ordenes);
        this.bitacora = Objects.requireNonNull(bitacora);
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        Long usuarioId = null;
        Mensaje respuesta;
        TipoMensaje tipo = peticion.getTipo();

        try {
            Optional<Token> sesion = tokens.validar(
                    peticion.getCampo(Mensaje.CAMPO_TOKEN),
                    System.currentTimeMillis());
            if (!sesion.isPresent()) {
                respuesta = Mensaje.crearError(CodigoError.TOKEN_INVALIDO);
            } else {
                Token token = sesion.get();
                usuarioId = token.getUsuarioId();
                if (tipo == TipoMensaje.CONSULTAR_ORDENES_PROPIAS
                        || tipo == TipoMensaje.CONSULTAR_ORDENES_PENDIENTES) {
                    respuesta = consultarLista(peticion, token, tipo);
                } else if (tipo == TipoMensaje.CONSULTAR_DETALLE_ORDEN) {
                    respuesta = consultarDetalle(peticion, token);
                } else {
                    respuesta = Mensaje.crearError(CodigoError.TIPO_NO_SOPORTADO);
                }
            }
        } catch (IllegalArgumentException excepcion) {
            respuesta = Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        } catch (SQLException | GeneralSecurityException | ExcepcionCifrado excepcion) {
            REGISTRO.log(Level.SEVERE, "No se pudieron consultar las órdenes.", excepcion);
            respuesta = Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }

        if (!registrarEvento(usuarioId, tipo, respuesta)) {
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
        return respuesta;
    }

    private Mensaje consultarLista(
            Mensaje peticion, Token token, TipoMensaje tipo)
            throws SQLException, ExcepcionCifrado {
        String rolPermitido = tipo == TipoMensaje.CONSULTAR_ORDENES_PROPIAS
                ? "OPERADOR" : "AUTORIZADOR";
        if (!rolPermitido.equals(token.getRolCodigo())) {
            return Mensaje.crearError(CodigoError.PERMISO_DENEGADO);
        }
        if (!peticion.tieneCampo(Mensaje.CAMPO_TOKEN)
                || !CAMPOS_LISTA.containsAll(peticion.getCampos().keySet())) {
            return Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        }

        long folioPosterior = leerFolioPosterior(
                peticion.getCampo(CamposOrden.CAMPO_FOLIO_POSTERIOR));
        int limite = leerLimite(peticion.getCampo(CamposOrden.CAMPO_LIMITE));
        UsuarioId usuarioId = new UsuarioId(token.getUsuarioId());
        List<ResumenOrden> resumenes = tipo == TipoMensaje.CONSULTAR_ORDENES_PROPIAS
                ? ordenes.consultarPropias(usuarioId, folioPosterior, limite)
                : ordenes.consultarPendientes(usuarioId, folioPosterior, limite);

        Map<String, String> campos = new LinkedHashMap<>();
        campos.put(CamposOrden.CAMPO_CANTIDAD, Integer.toString(resumenes.size()));
        long siguienteFolio = resumenes.isEmpty() ? folioPosterior
                : resumenes.get(resumenes.size() - 1).getFolio().getNumeroFolio();
        campos.put(CamposOrden.CAMPO_SIGUIENTE_FOLIO, Long.toString(siguienteFolio));

        for (int indice = 0; indice < resumenes.size(); indice++) {
            ResumenOrden resumen = resumenes.get(indice);
            String prefijo = CamposOrden.prefijoOrden(indice);
            campos.put(prefijo + CamposOrden.CAMPO_ORDEN_ID, resumen.getFolio().toString());
            campos.put(prefijo + CamposOrden.CAMPO_SOLICITANTE_ID,
                    resumen.getSolicitanteId().toString());
            campos.put(prefijo + CamposOrden.CAMPO_NOMBRE_SOLICITANTE,
                    resumen.getNombreSolicitante());
            campos.put(prefijo + CamposOrden.CAMPO_MONTO, resumen.getMonto().toString());
            campos.put(prefijo + CamposOrden.CAMPO_BENEFICIARIO,
                    resumen.getBeneficiario().toString());
            campos.put(prefijo + CamposOrden.CAMPO_DESCRIPCION,
                    resumen.getDescripcion().toString());
            campos.put(prefijo + CamposOrden.CAMPO_ESTADO, resumen.getEstado().name());
            campos.put(prefijo + CamposOrden.CAMPO_FECHA_CREACION_EPOCH_MS,
                    Long.toString(resumen.getFechaCreacionEpochMs()));
        }
        return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
    }

    private Mensaje consultarDetalle(Mensaje peticion, Token token)
            throws SQLException {
        boolean esOperador = "OPERADOR".equals(token.getRolCodigo());
        boolean esAutorizador = "AUTORIZADOR".equals(token.getRolCodigo());
        if (!esOperador && !esAutorizador) {
            return Mensaje.crearError(CodigoError.PERMISO_DENEGADO);
        }
        if (!peticion.getCampos().keySet().equals(CAMPOS_DETALLE)) {
            return Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        }

        String textoFolio = peticion.getCampo(CamposOrden.CAMPO_ORDEN_ID);
        if (!textoFolio.matches("[0-9]{1,19}")) {
            return Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        }
        Folio folio = new Folio(Long.parseLong(textoFolio));
        UsuarioId usuarioId = new UsuarioId(token.getUsuarioId());

        final Optional<DetalleOrden> detalle;
        try {
            detalle = esOperador
                    ? ordenes.buscarDetallePropio(usuarioId, folio)
                    : ordenes.buscarDetallePendiente(usuarioId, folio);
        } catch (ExcepcionCifrado | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.WARNING,
                    "No se pudo comprobar la integridad de la orden con folio " + folio,
                    excepcion);
            return Mensaje.crearError(CodigoError.INTEGRIDAD_ORDEN_INVALIDA);
        }

        return detalle.isPresent()
                ? crearRespuestaDetalle(detalle.get())
                : Mensaje.crearError(CodigoError.ORDEN_NO_DISPONIBLE);
    }

    private static long leerFolioPosterior(String textoFolio) {
        if (textoFolio == null) {
            return 0;
        }
        if (!textoFolio.matches("[0-9]{1,19}")) {
            throw new IllegalArgumentException("El folio de paginación no es válido.");
        }
        return Long.parseLong(textoFolio);
    }

    private static int leerLimite(String textoLimite) {
        if (textoLimite == null) {
            return OrdenRepository.MAXIMO_ORDENES_POR_PAGINA;
        }
        if (!textoLimite.matches("[0-9]{1,2}")) {
            throw new IllegalArgumentException("El límite de la consulta no es válido.");
        }
        int limite = Integer.parseInt(textoLimite);
        if (limite < 1 || limite > OrdenRepository.MAXIMO_ORDENES_POR_PAGINA) {
            throw new IllegalArgumentException("La consulta admite entre 1 y 8 órdenes.");
        }
        return limite;
    }

    private static Mensaje crearRespuestaDetalle(DetalleOrden detalle) {
        ResumenOrden resumen = detalle.getResumen();
        DocumentosRespaldo documentos = detalle.getDocumentos();
        Map<String, String> campos = new LinkedHashMap<>();
        campos.put(CamposOrden.CAMPO_ORDEN_ID, resumen.getFolio().toString());
        campos.put(CamposOrden.CAMPO_SOLICITANTE_ID,
                resumen.getSolicitanteId().toString());
        campos.put(CamposOrden.CAMPO_NOMBRE_SOLICITANTE, resumen.getNombreSolicitante());
        campos.put(CamposOrden.CAMPO_MONTO, resumen.getMonto().toString());
        campos.put(CamposOrden.CAMPO_BENEFICIARIO,
                resumen.getBeneficiario().toString());
        campos.put(CamposOrden.CAMPO_DESCRIPCION,
                resumen.getDescripcion().toString());
        campos.put(CamposOrden.CAMPO_ESTADO, resumen.getEstado().name());
        campos.put(CamposOrden.CAMPO_FECHA_CREACION_EPOCH_MS,
                Long.toString(resumen.getFechaCreacionEpochMs()));
        if (documentos.getCantidad() == 1) {
            agregarDocumento(campos, "", documentos.getDocumentos().get(0));
        } else {
            campos.put(CamposOrden.CAMPO_CANTIDAD_DOCUMENTOS,
                    Integer.toString(documentos.getCantidad()));
            for (int indice = 0; indice < documentos.getCantidad(); indice++) {
                agregarDocumento(campos, CamposOrden.prefijoDocumento(indice),
                        documentos.getDocumentos().get(indice));
            }
        }
        campos.put(CamposOrden.CAMPO_FIRMA_SOLICITANTE,
                codificarBytes(detalle.getFirmaSolicitante()));
        campos.put(CamposOrden.CAMPO_LLAVE_PUBLICA,
                codificarBytes(detalle.getLlavePublicaSolicitanteDer()));
        return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
    }

    private static void agregarDocumento(
            Map<String, String> campos, String prefijo, DocumentoRespaldo documento) {
        campos.put(prefijo + CamposOrden.CAMPO_DOCUMENTO_NOMBRE,
                documento.getNombreArchivo());
        campos.put(prefijo + CamposOrden.CAMPO_DOCUMENTO_TIPO_MIME,
                documento.getTipoMime());
        campos.put(prefijo + CamposOrden.CAMPO_DOCUMENTO_CONTENIDO,
                codificarBytes(documento.getContenidoArchivo()));
        campos.put(prefijo + CamposOrden.CAMPO_DOCUMENTO_HASH,
                codificarBytes(documento.getHashArchivo()));
    }

    private static String codificarBytes(byte[] contenido) {
        try {
            return Base64.getEncoder().encodeToString(contenido);
        } finally {
            Arrays.fill(contenido, (byte) 0);
        }
    }

    private boolean registrarEvento(
            Long usuarioId, TipoMensaje tipo, Mensaje respuesta) {
        String resultado = "EXITOSO";
        String detalle = "Consulta atendida.";
        if (respuesta.esError()) {
            CodigoError codigo = respuesta.getCodigoError();
            resultado = codigo == CodigoError.ERROR_INTERNO
                    || codigo == CodigoError.INTEGRIDAD_ORDEN_INVALIDA
                    ? "ERROR" : "RECHAZADO";
            detalle = tipo == TipoMensaje.CONSULTAR_DETALLE_ORDEN
                    ? "Consulta de detalle: " + codigo.name()
                    : "Consulta de órdenes: " + codigo.name();
        } else if (tipo == TipoMensaje.CONSULTAR_DETALLE_ORDEN) {
            detalle = "Detalle consultado. Folio: "
                    + respuesta.getCampo(CamposOrden.CAMPO_ORDEN_ID);
        } else {
            detalle = "Consulta de órdenes atendida.";
        }

        try {
            bitacora.registrarEvento(usuarioId, tipo.name(), resultado,
                    detalle, System.currentTimeMillis());
            return true;
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.SEVERE,
                    "No se pudo guardar el evento de consulta de órdenes.", excepcion);
            return false;
        }
    }
}
