package securevault.server.red;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.protocolo.CamposOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.datos.LlavePublicaRepository;
import securevault.server.seguridad.ServicioBitacora;
import securevault.server.seguridad.ServicioTokenHmac;
import securevault.server.seguridad.Token;

/**
 *
 * @author adair
 */
public final class ManejadorRegistroLlavePublica implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorRegistroLlavePublica.class.getName());

    private static final int MAXIMO_LLAVE_PUBLICA_BYTES = 1024;
    private static final int MAXIMO_LLAVE_BASE64_CARACTERES = 1368;
    private static final int MINIMO_RSA_BITS = 2048;
    private static final int MAXIMO_RSA_BITS = 4096;

    private final ServicioTokenHmac tokens;
    private final LlavePublicaRepository llavesPublicas;
    private final ServicioBitacora bitacora;

    public ManejadorRegistroLlavePublica(
            ServicioTokenHmac tokens,
            LlavePublicaRepository llavesPublicas,
            ServicioBitacora bitacora) {
        this.tokens = Objects.requireNonNull(tokens);
        this.llavesPublicas = Objects.requireNonNull(llavesPublicas);
        this.bitacora = Objects.requireNonNull(bitacora);
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        Long usuarioId = null;
        Mensaje respuesta;

        try {
            Optional<Token> sesion = tokens.validar(
                    peticion.getCampo(Mensaje.CAMPO_TOKEN),
                    System.currentTimeMillis());

            if (!sesion.isPresent()) {
                respuesta = Mensaje.crearError(CodigoError.TOKEN_INVALIDO);
            } else {
                Token token = sesion.get();
                usuarioId = token.getUsuarioId();
                respuesta = registrarLlave(peticion, token);
            }
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.SEVERE,
                    "No se pudo procesar el registro de la llave pública.",
                    excepcion);
            respuesta = Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }

        if (!registrarEvento(usuarioId, respuesta)) {
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
        return respuesta;
    }

    private Mensaje registrarLlave(Mensaje peticion, Token token)
            throws SQLException {

        if (!"OPERADOR".equals(token.getRolCodigo())
                && !"AUTORIZADOR".equals(token.getRolCodigo())) {
            return Mensaje.crearError(CodigoError.PERMISO_DENEGADO);
        }

        if (peticion.getTipo() != TipoMensaje.REGISTRAR_LLAVE_PUBLICA
                || peticion.getCampos().size() != 2
                || !peticion.tieneCampo(Mensaje.CAMPO_TOKEN)
                || !peticion.tieneCampo(CamposOrden.CAMPO_LLAVE_PUBLICA)) {
            return Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        }

        final byte[] llavePublicaDer;
        try {
            llavePublicaDer = decodificarLlavePublica(
                    peticion.getCampo(CamposOrden.CAMPO_LLAVE_PUBLICA));
        } catch (IllegalArgumentException | GeneralSecurityException excepcion) {
            return Mensaje.crearError(CodigoError.MENSAJE_INVALIDO);
        }

        long usuarioId = token.getUsuarioId();
        if (llavesPublicas.registrarSiNoExiste(usuarioId, llavePublicaDer)) {
            return Mensaje.crearSinCampos(TipoMensaje.RESPUESTA_EXITOSA);
        }

        Optional<byte[]> llaveRegistrada =
                llavesPublicas.buscarPorUsuarioId(usuarioId);
        if (llaveRegistrada.isPresent()
                && Arrays.equals(llaveRegistrada.get(), llavePublicaDer)) {
            return Mensaje.crearSinCampos(TipoMensaje.RESPUESTA_EXITOSA);
        }

        return Mensaje.crearError(CodigoError.PERMISO_DENEGADO);
    }

    static byte[] decodificarLlavePublica(String llavePublicaBase64)
            throws GeneralSecurityException {

        if (llavePublicaBase64 == null || llavePublicaBase64.isEmpty()
                || llavePublicaBase64.length() > MAXIMO_LLAVE_BASE64_CARACTERES) {
            throw new IllegalArgumentException("El tamaño de la pública es inválido.");
        }

        byte[] llavePublicaDer = Base64.getDecoder().decode(llavePublicaBase64);
        if (llavePublicaDer.length == 0
                || llavePublicaDer.length > MAXIMO_LLAVE_PUBLICA_BYTES) {
            throw new IllegalArgumentException("El tamaño de la pública es inválido.");
        }

        RSAPublicKey llavePublica = (RSAPublicKey) KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(llavePublicaDer));
        int longitudBits = llavePublica.getModulus().bitLength();
        if (longitudBits < MINIMO_RSA_BITS || longitudBits > MAXIMO_RSA_BITS
                || !llavePublica.getModulus().testBit(0)
                || llavePublica.getPublicExponent().bitLength() < 2
                || !llavePublica.getPublicExponent().testBit(0)) {
            throw new IllegalArgumentException("La pública RSA no es válida.");
        }

        return llavePublica.getEncoded();
    }

    private boolean registrarEvento(Long usuarioId, Mensaje respuesta) {
        String resultado = "EXITOSO";
        String detalle = "Registro de llave pública confirmado.";
        if (respuesta.esError()) {
            boolean errorInterno = respuesta.getCodigoError() == CodigoError.ERROR_INTERNO;
            resultado = errorInterno ? "ERROR" : "RECHAZADO";
            detalle = "Registro de llave pública: " + respuesta.getCodigoError().name();
        }

        try {
            bitacora.registrarEvento(usuarioId,
                    TipoMensaje.REGISTRAR_LLAVE_PUBLICA.name(),
                    resultado, detalle, System.currentTimeMillis());
            return true;
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.SEVERE,
                    "No se pudo guardar el evento de registro de llave pública.",
                    excepcion);
            return false;
        }
    }
}
