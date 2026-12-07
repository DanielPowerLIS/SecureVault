package securevault.server.red;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.seguridad.DescifradorAutenticacion;
import securevault.server.seguridad.ServicioBitacora;
import securevault.server.seguridad.ServicioMfaCorreo;
import securevault.server.seguridad.ServicioTokenHmac;
import securevault.server.seguridad.TokenEmitido;
import securevault.server.seguridad.UsuarioAutenticado;

/**
 * Descifra y comprueba el código de correo después de validar la firma del
 * proxy, y emite el token de sesión cuando el desafío es correcto.
 */
public final class ManejadorVerificarCodigoMfa implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorVerificarCodigoMfa.class.getName());

    private final ServicioMfaCorreo mfaCorreo;
    private final ServicioTokenHmac tokens;
    private final DescifradorAutenticacion descifrador;
    private final ServicioBitacora bitacora;

    public ManejadorVerificarCodigoMfa(
            ServicioMfaCorreo mfaCorreo,
            ServicioTokenHmac tokens,
            DescifradorAutenticacion descifrador,
            ServicioBitacora bitacora) {
        this.mfaCorreo = mfaCorreo;
        this.tokens = tokens;
        this.descifrador = descifrador;
        this.bitacora = bitacora;
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        String codigoCifrado =
                peticion.getCampo(Mensaje.CAMPO_CODIGO_MFA_CIFRADO);
        String desafioId = peticion.getCampo(Mensaje.CAMPO_DESAFIO_MFA_ID);
        if (codigoCifrado == null || desafioId == null) {
            if (!registrarEvento(null, "VERIFICACION_MFA", "RECHAZADO",
                    "Solicitud de verificación incompleta.")) {
                return Mensaje.crearError(CodigoError.ERROR_INTERNO);
            }
            return Mensaje.crearError(CodigoError.AUTENTICACION_INVALIDA);
        }

        char[] codigo = null;
        try {
            codigo = descifrador.descifrarCodigoMfa(codigoCifrado);
            Optional<UsuarioAutenticado> resultado =
                    mfaCorreo.verificarCodigo(
                            desafioId,
                            codigo,
                            System.currentTimeMillis());
            if (!resultado.isPresent()) {
                if (!registrarEvento(null, "VERIFICACION_MFA", "RECHAZADO",
                        "Código MFA no válido o desafío vencido.")) {
                    return Mensaje.crearError(CodigoError.ERROR_INTERNO);
                }
                return Mensaje.crearError(
                        CodigoError.AUTENTICACION_INVALIDA);
            }

            UsuarioAutenticado usuario = resultado.get();
            if (!registrarEvento(usuario.getUsuarioId(), "VERIFICACION_MFA",
                    "ACEPTADO", "Código MFA verificado correctamente.")) {
                return Mensaje.crearError(CodigoError.ERROR_INTERNO);
            }
            TokenEmitido token = tokens.emitir(
                    usuario, System.currentTimeMillis());

            Map<String, String> campos = new LinkedHashMap<>();
            campos.put(Mensaje.CAMPO_TOKEN, token.getToken());
            campos.put(Mensaje.CAMPO_EXPIRA_EN_MS,
                    Long.toString(token.getExpiraEnMs()));
            campos.put(Mensaje.CAMPO_USUARIO_ID,
                    Long.toString(usuario.getUsuarioId()));
            campos.put(Mensaje.CAMPO_NOMBRE_USUARIO,
                    usuario.getNombreUsuario());
            campos.put(Mensaje.CAMPO_ROL_CODIGO,
                    usuario.getRolCodigo());
            return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
        } catch (ExcepcionCifrado excepcion) {
            if (!registrarEvento(null, "VERIFICACION_MFA", "RECHAZADO",
                    "No se pudo validar el código MFA.")) {
                return Mensaje.crearError(CodigoError.ERROR_INTERNO);
            }
            return Mensaje.crearError(CodigoError.AUTENTICACION_INVALIDA);
        } catch (GeneralSecurityException excepcion) {
            registrarEvento(null, "VERIFICACION_MFA", "ERROR",
                    "No se pudo completar la verificación MFA.");
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo procesar la verificación MFA.",
                    excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        } finally {
            if (codigo != null) {
                Arrays.fill(codigo, '\0');
            }
        }
    }

    private boolean registrarEvento(
            Long usuarioId,
            String accion,
            String resultado,
            String detalle) {
        try {
            bitacora.registrarEvento(
                    usuarioId,
                    accion,
                    resultado,
                    detalle,
                    System.currentTimeMillis());
            return true;
        } catch (java.sql.SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo guardar un evento de autenticación.",
                    excepcion);
            return false;
        }
    }
}
