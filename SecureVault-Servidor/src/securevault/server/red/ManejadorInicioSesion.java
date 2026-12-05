package securevault.server.red;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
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
import securevault.server.seguridad.ServicioAutenticacion;
import securevault.server.seguridad.ServicioTokenHmac;
import securevault.server.seguridad.TokenEmitido;
import securevault.server.seguridad.UsuarioAutenticado;

/** Autentica las credenciales y emite el token de sesión. */
public final class ManejadorInicioSesion implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorInicioSesion.class.getName());

    private final ServicioAutenticacion autenticacion;
    private final ServicioTokenHmac tokens;

    public ManejadorInicioSesion(
            ServicioAutenticacion autenticacion,
            ServicioTokenHmac tokens) {
        this.autenticacion = autenticacion;
        this.tokens = tokens;
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        String contrasenaTexto = peticion.getCampo("contrasena");
        if (contrasenaTexto == null) {
            return Mensaje.crearError(CodigoError.AUTENTICACION_INVALIDA);
        }

        char[] contrasena = contrasenaTexto.toCharArray();
        try {
            Optional<UsuarioAutenticado> resultado =
                    autenticacion.autenticar(
                            peticion.getCampo("nombreUsuario"),
                            contrasena,
                            peticion.getCampo("codigoMfa"));

            if (!resultado.isPresent()) {
                return Mensaje.crearError(
                        CodigoError.AUTENTICACION_INVALIDA);
            }

            long ahora = System.currentTimeMillis();
            UsuarioAutenticado usuario = resultado.get();
            TokenEmitido token = tokens.emitir(usuario, ahora);

            Map<String, String> campos = new LinkedHashMap<>();
            campos.put("token", token.getToken());
            campos.put("expiraEnMs",
                    Long.toString(token.getExpiraEnMs()));
            campos.put("usuarioId",
                    Long.toString(usuario.getUsuarioId()));
            campos.put("nombreUsuario", usuario.getNombreUsuario());
            campos.put("rolCodigo", usuario.getRolCodigo());

            return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
        } catch (SQLException
                | GeneralSecurityException
                | ExcepcionCifrado excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo procesar el inicio de sesión.",
                    excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        } finally {
            Arrays.fill(contrasena, '\0');
        }
    }
}
