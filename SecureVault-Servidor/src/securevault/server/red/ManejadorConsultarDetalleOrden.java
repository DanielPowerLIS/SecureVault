package securevault.server.red;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.Base64;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.protocolo.CamposOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.datos.OrdenRepository;
import securevault.server.seguridad.ServicioBitacora;
import securevault.server.seguridad.ServicioTokenHmac;
import securevault.server.seguridad.Token;

/**
 *
 * @author adair
 */
public final class ManejadorConsultarDetalleOrden implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorConsultarDetalleOrden.class.getName());
    private static final Set<String> CAMPOS_CONSULTA = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(Mensaje.CAMPO_TOKEN, CamposOrden.CAMPO_ORDEN_ID)));

    private final ServicioTokenHmac tokens;
    private final OrdenRepository ordenes;
    private final ServicioBitacora bitacora;

    public ManejadorConsultarDetalleOrden(
            ServicioTokenHmac tokens, OrdenRepository ordenes, ServicioBitacora bitacora) {
        this.tokens = Objects.requireNonNull(tokens);
        this.ordenes = Objects.requireNonNull(ordenes);
        this.bitacora = Objects.requireNonNull(bitacora);
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        Long usuarioId = null;
        Mensaje respuesta;

        try {
            Optional<Token> sesion = tokens.validar(
                    peticion.getCampo(Mensaje.CAMPO_TOKEN), System.currentTimeMillis());
            if (!sesion.isPresent()) {
                respuesta = Mensaje.crearError(CodigoError.TOKEN_INVALIDO);
            } else {
                Token token = sesion.get();
                usuarioId = token.getUsuarioId();
                respuesta = consultar(peticion, token);
            }
        } catch (IllegalArgumentException excepcion) {
            respuesta = Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.SEVERE, "No se pudo consultar el detalle de la orden.", excepcion);
            respuesta = Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }

        if (!registrarEvento(usuarioId, respuesta)) {
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
        return respuesta;
    }

    private Mensaje consultar(Mensaje peticion, Token token) throws SQLException {
        boolean esOperador = "OPERADOR".equals(token.getRolCodigo());
        boolean esAutorizador = "AUTORIZADOR".equals(token.getRolCodigo());
        if (!esOperador && !esAutorizador) {
            return Mensaje.crearError(CodigoError.PERMISO_DENEGADO);
        }
        if (peticion.getTipo() != TipoMensaje.CONSULTAR_DETALLE_ORDEN
                || !peticion.getCampos().keySet().equals(CAMPOS_CONSULTA)) {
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
            detalle = esOperador ? ordenes.buscarDetallePropio(usuarioId, folio)
                    : ordenes.buscarDetallePendiente(usuarioId, folio);
        } catch (ExcepcionCifrado | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.WARNING,
                    "No se pudo comprobar la integridad de la orden con folio " + folio,
                    excepcion);
            return Mensaje.crearError(CodigoError.INTEGRIDAD_ORDEN_INVALIDA);
        }

        if (!detalle.isPresent()) {
            return Mensaje.crearError(CodigoError.ORDEN_NO_DISPONIBLE);
        }
        return crearRespuesta(detalle.get());
    }

    private static Mensaje crearRespuesta(DetalleOrden detalle) {
        ResumenOrden resumen = detalle.getResumen();
        List<DocumentoRespaldo> documentos = detalle.getDocumentos();
        Map<String, String> campos = new LinkedHashMap<>();
        campos.put(CamposOrden.CAMPO_ORDEN_ID, resumen.getFolio().toString());
        campos.put(CamposOrden.CAMPO_SOLICITANTE_ID, resumen.getSolicitanteId().toString());
        campos.put(CamposOrden.CAMPO_MONTO, resumen.getMonto().toString());
        campos.put(CamposOrden.CAMPO_BENEFICIARIO, resumen.getBeneficiario().toString());
        campos.put(CamposOrden.CAMPO_DESCRIPCION, resumen.getDescripcion().toString());
        campos.put(CamposOrden.CAMPO_ESTADO, resumen.getEstado().name());
        campos.put(CamposOrden.CAMPO_FECHA_CREACION_EPOCH_MS,
                Long.toString(resumen.getFechaCreacionEpochMs()));
        campos.put(CamposOrden.CAMPO_DOCUMENTOS_CANTIDAD,
                Integer.toString(documentos.size()));
        for (int indice = 0; indice < documentos.size(); indice++) {
            DocumentoRespaldo documento = documentos.get(indice);
            campos.put(CamposOrden.campoDocumentoNombre(indice),
                    documento.getNombreArchivo());
            campos.put(CamposOrden.campoDocumentoTipoMime(indice),
                    documento.getTipoMime());
            campos.put(CamposOrden.campoDocumentoContenido(indice),
                    codificarBytes(documento.getContenidoArchivo()));
            campos.put(CamposOrden.campoDocumentoHash(indice),
                    codificarBytes(documento.getHashArchivo()));
        }
        campos.put(CamposOrden.CAMPO_FIRMA_SOLICITANTE,
                codificarBytes(detalle.getFirmaSolicitante()));
        campos.put(CamposOrden.CAMPO_LLAVE_PUBLICA,
                codificarBytes(detalle.getLlavePublicaSolicitanteDer()));
        return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
    }

    private static String codificarBytes(byte[] contenido) {
        try {
            return Base64.getEncoder().encodeToString(contenido);
        } finally {
            Arrays.fill(contenido, (byte) 0);
        }
    }

    private boolean registrarEvento(Long usuarioId, Mensaje respuesta) {
        String resultado = "EXITOSO";
        String detalle = "Detalle consultado. Folio: "
                + respuesta.getCampo(CamposOrden.CAMPO_ORDEN_ID);
        if (respuesta.esError()) {
            CodigoError codigo = respuesta.getCodigoError();
            resultado = codigo == CodigoError.ERROR_INTERNO
                    || codigo == CodigoError.INTEGRIDAD_ORDEN_INVALIDA
                    ? "ERROR" : "RECHAZADO";
            detalle = "Consulta de detalle: " + codigo.name();
        }

        try {
            bitacora.registrarEvento(usuarioId, TipoMensaje.CONSULTAR_DETALLE_ORDEN.name(),
                    resultado, detalle, System.currentTimeMillis());
            return true;
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.SEVERE,
                    "No se pudo guardar el evento de consulta de detalle.", excepcion);
            return false;
        }
    }
}

