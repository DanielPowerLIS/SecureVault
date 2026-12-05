package securevault.server.red;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.server.seguridad.ServicioTokenHmac;

/** Revoca el token que identifica la sesión que se cierra. */
public final class ManejadorCierreSesion implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorCierreSesion.class.getName());

    private final ServicioTokenHmac tokens;

    public ManejadorCierreSesion(ServicioTokenHmac tokens) {
        this.tokens = tokens;
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        try {
            boolean revocado = tokens.revocar(
                    peticion.getCampo("token"),
                    "CIERRE_SESION",
                    System.currentTimeMillis());

            if (!revocado) {
                return Mensaje.crearError(CodigoError.TOKEN_INVALIDO);
            }

            return Mensaje.crearSinCampos(TipoMensaje.RESPUESTA_EXITOSA);
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo procesar el cierre de sesión.",
                    excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
    }
}
