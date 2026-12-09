package securevault.server.red;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.ArrayList;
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
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.Monto;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.protocolo.CamposOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.datos.LlavePublicaRepository;
import securevault.server.datos.OrdenRepository;
import securevault.server.seguridad.ServicioBitacora;
import securevault.server.seguridad.ServicioTokenHmac;
import securevault.server.seguridad.Token;
import securevault.server.seguridad.VerificadorFirmaOrden;

/**
 *
 * @author adair
 */
public final class ManejadorRegistroOrden implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorRegistroOrden.class.getName());

    private static final Set<String> CAMPOS_REGISTRO_BASE = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(Mensaje.CAMPO_TOKEN,
                    CamposOrden.CAMPO_MONTO, CamposOrden.CAMPO_BENEFICIARIO,
                    CamposOrden.CAMPO_DESCRIPCION, CamposOrden.CAMPO_FIRMA_SOLICITANTE,
                    CamposOrden.CAMPO_DOCUMENTOS_CANTIDAD)));

    private final ServicioTokenHmac tokens;
    private final LlavePublicaRepository llavesPublicas;
    private final OrdenRepository ordenes;
    private final ServicioBitacora bitacora;
    private final VerificadorFirmaOrden verificador = new VerificadorFirmaOrden();

    public ManejadorRegistroOrden(
            ServicioTokenHmac tokens,
            LlavePublicaRepository llavesPublicas,
            OrdenRepository ordenes,
            ServicioBitacora bitacora) {
        this.tokens = Objects.requireNonNull(tokens);
        this.llavesPublicas = Objects.requireNonNull(llavesPublicas);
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
                respuesta = registrarOrden(peticion, token);
            }
        } catch (IllegalArgumentException excepcion) {
            respuesta = Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        } catch (SQLException | GeneralSecurityException | ExcepcionCifrado excepcion) {
            REGISTRO.log(Level.SEVERE, "No se pudo registrar la orden.", excepcion);
            respuesta = Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }

        String resultado = "EXITOSO";
        String detalle = "Orden registrada con folio "
                + respuesta.getCampo(CamposOrden.CAMPO_ORDEN_ID) + ".";
        if (respuesta.esError()) {
            resultado = respuesta.getCodigoError() == CodigoError.ERROR_INTERNO
                    ? "ERROR" : "RECHAZADO";
            detalle = "Registro de orden: " + respuesta.getCodigoError().name();
        }

        if (!registrarEvento(usuarioId, resultado, detalle)) {
            if (respuesta.esError()) {
                return Mensaje.crearError(CodigoError.ERROR_INTERNO);
            }
            REGISTRO.severe("La orden se guardó, pero falló su evento final de bitácora. "
                    + "Folio: " + respuesta.getCampo(CamposOrden.CAMPO_ORDEN_ID));
        }
        return respuesta;
    }

    private Mensaje registrarOrden(Mensaje peticion, Token token)
            throws SQLException, GeneralSecurityException, ExcepcionCifrado {

        if (!"OPERADOR".equals(token.getRolCodigo())) {
            return Mensaje.crearError(CodigoError.PERMISO_DENEGADO);
        }
        if (peticion.getTipo() != TipoMensaje.REGISTRAR_ORDEN
                || !peticion.getCampos().keySet().containsAll(CAMPOS_REGISTRO_BASE)) {
            return Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        }

        int cantidadDocumentos = Integer.parseInt(
                peticion.getCampo(CamposOrden.CAMPO_DOCUMENTOS_CANTIDAD));
        if (cantidadDocumentos < 1
                || cantidadDocumentos > CamposOrden.MAXIMO_DOCUMENTOS_ORDEN
                || !peticion.getCampos().keySet().equals(
                        camposRegistroEsperados(cantidadDocumentos))) {
            return Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        }

        UsuarioId solicitanteId = new UsuarioId(token.getUsuarioId());
        Monto monto = new Monto(peticion.getCampo(CamposOrden.CAMPO_MONTO));
        Beneficiario beneficiario = new Beneficiario(
                peticion.getCampo(CamposOrden.CAMPO_BENEFICIARIO));
        Descripcion descripcion = new Descripcion(
                peticion.getCampo(CamposOrden.CAMPO_DESCRIPCION));

        byte[] firma = null;
        List<DocumentoRespaldo> documentos = new ArrayList<>();
        try {
            firma = decodificarBytes(
                    peticion.getCampo(CamposOrden.CAMPO_FIRMA_SOLICITANTE), 256, 512);
            for (int indice = 0; indice < cantidadDocumentos; indice++) {
                byte[] contenidoDocumento = decodificarBytes(
                        peticion.getCampo(CamposOrden.campoDocumentoContenido(indice)),
                        1, DocumentoRespaldo.TAMANO_MAXIMO_BYTES);
                try {
                    documentos.add(new DocumentoRespaldo(
                            peticion.getCampo(CamposOrden.campoDocumentoNombre(indice)),
                            peticion.getCampo(CamposOrden.campoDocumentoTipoMime(indice)),
                            contenidoDocumento));
                } finally {
                    Arrays.fill(contenidoDocumento, (byte) 0);
                }
            }

            Optional<byte[]> llavePublica = llavesPublicas.buscarPorUsuarioId(
                    solicitanteId.getIdentificadorUsuario());
            if (!llavePublica.isPresent()) {
                return Mensaje.crearError(CodigoError.LLAVE_PUBLICA_NO_REGISTRADA);
            }
            byte[] llavePublicaDer = llavePublica.get();
            try {
                if (!verificador.verificarRegistroV2(solicitanteId, monto,
                        beneficiario, descripcion, documentos,
                        llavePublicaDer, firma)) {
                    return Mensaje.crearError(CodigoError.FIRMA_INVALIDA);
                }
            } finally {
                Arrays.fill(llavePublicaDer, (byte) 0);
            }

            if (!registrarEvento(token.getUsuarioId(), "VALIDADO",
                    "Datos y firma de registro verificados; iniciando persistencia.")) {
                return Mensaje.crearError(CodigoError.ERROR_INTERNO);
            }

            Folio folio = ordenes.registrar(solicitanteId, monto, beneficiario,
                    descripcion, documentos, firma);

            Map<String, String> campos = new LinkedHashMap<>();
            campos.put(CamposOrden.CAMPO_ORDEN_ID, folio.toString());
            campos.put(CamposOrden.CAMPO_ESTADO, "PENDIENTE");
            return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
        } finally {
            if (firma != null) {
                Arrays.fill(firma, (byte) 0);
            }
        }
    }

    private static Set<String> camposRegistroEsperados(int cantidadDocumentos) {
        Set<String> esperados = new HashSet<>(CAMPOS_REGISTRO_BASE);
        for (int indice = 0; indice < cantidadDocumentos; indice++) {
            esperados.add(CamposOrden.campoDocumentoNombre(indice));
            esperados.add(CamposOrden.campoDocumentoTipoMime(indice));
            esperados.add(CamposOrden.campoDocumentoContenido(indice));
        }
        return esperados;
    }

    private static byte[] decodificarBytes(
            String contenidoBase64, int minimoBytes, int maximoBytes) {

        int maximoCaracteres = ((maximoBytes + 2) / 3) * 4;
        if (contenidoBase64 == null || contenidoBase64.isEmpty()
                || contenidoBase64.length() > maximoCaracteres) {
            throw new IllegalArgumentException("El tamaño del campo binario no es válido.");
        }

        byte[] contenido = Base64.getDecoder().decode(contenidoBase64);
        if (contenido.length < minimoBytes || contenido.length > maximoBytes) {
            Arrays.fill(contenido, (byte) 0);
            throw new IllegalArgumentException("El tamaño del campo binario no es válido.");
        }
        return contenido;
    }

    private boolean registrarEvento(Long usuarioId, String resultado, String detalle) {
        try {
            bitacora.registrarEvento(usuarioId, TipoMensaje.REGISTRAR_ORDEN.name(),
                    resultado, detalle, System.currentTimeMillis());
            return true;
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.SEVERE,
                    "No se pudo guardar un evento de registro de orden.", excepcion);
            return false;
        }
    }
}
