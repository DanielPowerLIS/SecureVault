package securevault.server.red;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.server.seguridad.ServicioBitacora;
import securevault.server.seguridad.ServicioAutenticacion;
import securevault.server.seguridad.DesafioMfaCorreo;
import securevault.server.seguridad.DescifradorAutenticacion;
import securevault.server.seguridad.ServicioMfaCorreo;
import securevault.server.seguridad.UsuarioAutenticado;

/**
 * Descifra las credenciales después de validar la firma del proxy, verifica
 * la contraseña y solicita el código MFA por correo.
 */
public final class ManejadorInicioSesion implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorInicioSesion.class.getName());

    private final ServicioAutenticacion autenticacion;
    private final ServicioMfaCorreo mfaCorreo;
    private final DescifradorAutenticacion descifrador;
    private final ServicioBitacora bitacora;

    public ManejadorInicioSesion(
            ServicioAutenticacion autenticacion,
            ServicioMfaCorreo mfaCorreo,
            DescifradorAutenticacion descifrador,
            ServicioBitacora bitacora) {
        this.autenticacion = autenticacion;
        this.mfaCorreo = mfaCorreo;
        this.descifrador = descifrador;
        this.bitacora = bitacora;
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        String credencialesCifradas =
                peticion.getCampo(Mensaje.CAMPO_CREDENCIALES_CIFRADAS);
        if (credencialesCifradas == null) {
            if (!registrarEvento(null, "INICIO_SESION", "RECHAZADO",
                    "Solicitud de inicio incompleta.")) {
                return Mensaje.crearError(CodigoError.ERROR_INTERNO);
            }
            return Mensaje.crearError(CodigoError.AUTENTICACION_INVALIDA);
        }

        Long usuarioId = null;
        String accionEnCurso = "INICIO_SESION";
        try (DescifradorAutenticacion.Credenciales credenciales =
                descifrador.descifrarCredenciales(credencialesCifradas)) {
            char[] contrasena = credenciales.tomarContrasena();
            try {
                Optional<UsuarioAutenticado> resultado =
                        autenticacion.verificarContrasena(
                                credenciales.getNombreUsuario(), contrasena);

                if (!resultado.isPresent()) {
                    if (!registrarEvento(null, "INICIO_SESION", "RECHAZADO",
                            "Credenciales no válidas.")) {
                        return Mensaje.crearError(CodigoError.ERROR_INTERNO);
                    }
                    return Mensaje.crearError(
                            CodigoError.AUTENTICACION_INVALIDA);
                }

                UsuarioAutenticado usuario = resultado.get();
                usuarioId = usuario.getUsuarioId();
                accionEnCurso = "ENVIO_CODIGO_MFA";
                DesafioMfaCorreo desafio = mfaCorreo.enviarCodigo(
                        usuario, System.currentTimeMillis());

                if (!registrarEvento(usuarioId, "ENVIO_CODIGO_MFA",
                        "ENVIADO", "Código MFA enviado al correo verificado.")) {
                    return Mensaje.crearError(CodigoError.ERROR_INTERNO);
                }

                Map<String, String> campos = new LinkedHashMap<>();
                campos.put(Mensaje.CAMPO_DESAFIO_MFA_ID,
                        desafio.getDesafioMfaId());
                campos.put(Mensaje.CAMPO_EXPIRA_EN_MS,
                        Long.toString(desafio.getExpiraEnMs()));

                return new Mensaje(TipoMensaje.RESPUESTA_EXITOSA, campos);
            } finally {
                java.util.Arrays.fill(contrasena, '\0');
            }
        } catch (ExcepcionCifrado excepcion) {
            if (!registrarEvento(null, "INICIO_SESION", "RECHAZADO",
                    "No se pudieron validar las credenciales.")) {
                return Mensaje.crearError(CodigoError.ERROR_INTERNO);
            }
            return Mensaje.crearError(CodigoError.AUTENTICACION_INVALIDA);
        } catch (SQLException
                | GeneralSecurityException
                | IOException excepcion) {
            registrarEvento(usuarioId, accionEnCurso, "ERROR",
                    "No se pudo completar el inicio de sesión.");
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo procesar el inicio de sesión.",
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
