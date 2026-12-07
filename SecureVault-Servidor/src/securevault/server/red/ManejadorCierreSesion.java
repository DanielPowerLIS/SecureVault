package securevault.server.red;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.seguridad.ServicioBitacora;
import securevault.server.seguridad.ServicioTokenHmac;
import securevault.server.seguridad.Token;

/** Revoca el token que identifica la sesión que se cierra. */
public final class ManejadorCierreSesion implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorCierreSesion.class.getName());

    private final ServicioTokenHmac tokens;
    private final ServicioBitacora bitacora;

    public ManejadorCierreSesion(
            ServicioTokenHmac tokens,
            ServicioBitacora bitacora) {
        this.tokens = tokens;
        this.bitacora = bitacora;
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        String tokenRecibido = peticion.getCampo(Mensaje.CAMPO_TOKEN);
        long ahoraEpochMs = System.currentTimeMillis();
        Long usuarioId = null;

        try {
            Optional<Token> datosToken = tokens.validar(
                    tokenRecibido, ahoraEpochMs);
            if (datosToken.isPresent()) {
                usuarioId = datosToken.get().getUsuarioId();
            }

            boolean revocado = tokens.revocar(
                    tokenRecibido,
                    "CIERRE_SESION",
                    ahoraEpochMs);

            if (!revocado) {
                if (!registrarEvento(usuarioId, "CIERRE_SESION",
                        "RECHAZADO", "No se pudo validar la sesión.")) {
                    return Mensaje.crearError(CodigoError.ERROR_INTERNO);
                }
                return Mensaje.crearError(CodigoError.TOKEN_INVALIDO);
            }

            if (!registrarEvento(usuarioId, "CIERRE_SESION", "EXITOSO",
                    "Solicitud de cierre procesada.")) {
                return Mensaje.crearError(CodigoError.ERROR_INTERNO);
            }
            return Mensaje.crearSinCampos(TipoMensaje.RESPUESTA_EXITOSA);
        } catch (SQLException | GeneralSecurityException excepcion) {
            registrarEvento(usuarioId, "CIERRE_SESION", "ERROR",
                    "No se pudo completar el cierre de sesión.");
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo procesar el cierre de sesión.",
                    excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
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
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo guardar un evento de autenticación.",
                    excepcion);
            return false;
        }
    }
}
