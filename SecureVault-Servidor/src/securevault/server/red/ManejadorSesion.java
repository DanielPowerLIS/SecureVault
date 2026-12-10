/**
 *
 * @author daniel
 */
package securevault.server.red;

import java.io.IOException;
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
import securevault.server.seguridad.DescifradorAutenticacion;
import securevault.server.seguridad.DesafioMfaCorreo;
import securevault.server.seguridad.ServicioAutenticacion;
import securevault.server.seguridad.ServicioBitacora;
import securevault.server.seguridad.ServicioMfaCorreo;
import securevault.server.seguridad.ServicioTokenHmac;
import securevault.server.seguridad.Token;
import securevault.server.seguridad.TokenEmitido;
import securevault.server.seguridad.UsuarioAutenticado;

 public final class ManejadorSesion implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorSesion.class.getName());

    private final ServicioAutenticacion autenticacion;
    private final ServicioMfaCorreo mfaCorreo;
    private final ServicioTokenHmac tokens;
    private final DescifradorAutenticacion descifrador;
    private final ServicioBitacora bitacora;

    public ManejadorSesion(
            ServicioAutenticacion autenticacion,
            ServicioMfaCorreo mfaCorreo,
            ServicioTokenHmac tokens,
            DescifradorAutenticacion descifrador,
            ServicioBitacora bitacora) {
        this.autenticacion = autenticacion;
        this.mfaCorreo = mfaCorreo;
        this.tokens = tokens;
        this.descifrador = descifrador;
        this.bitacora = bitacora;
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        switch (peticion.getTipo()) {
            case INICIAR_SESION:
                return iniciarSesion(peticion);
            case VERIFICAR_CODIGO_MFA:
                return verificarCodigoMfa(peticion);
            case CERRAR_SESION:
                return cerrarSesion(peticion);
            default:
                return Mensaje.crearError(CodigoError.TIPO_NO_SOPORTADO);
        }
    }

    private Mensaje iniciarSesion(Mensaje peticion) {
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
                Arrays.fill(contrasena, '\0');
            }
        } catch (ExcepcionCifrado excepcion) {
            if (!registrarEvento(null, "INICIO_SESION", "RECHAZADO",
                    "No se pudieron validar las credenciales.")) {
                return Mensaje.crearError(CodigoError.ERROR_INTERNO);
            }
            return Mensaje.crearError(CodigoError.AUTENTICACION_INVALIDA);
        } catch (SQLException | GeneralSecurityException | IOException excepcion) {
            registrarEvento(usuarioId, accionEnCurso, "ERROR",
                    "No se pudo completar el inicio de sesión.");
            REGISTRO.log(Level.SEVERE,
                    "No se pudo procesar el inicio de sesión.", excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
    }

    private Mensaje verificarCodigoMfa(Mensaje peticion) {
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
            Optional<UsuarioAutenticado> resultado = mfaCorreo.verificarCodigo(
                    desafioId, codigo, System.currentTimeMillis());
            if (!resultado.isPresent()) {
                if (!registrarEvento(null, "VERIFICACION_MFA", "RECHAZADO",
                        "Código MFA no válido o desafío vencido.")) {
                    return Mensaje.crearError(CodigoError.ERROR_INTERNO);
                }
                return Mensaje.crearError(CodigoError.AUTENTICACION_INVALIDA);
            }

            UsuarioAutenticado usuario = resultado.get();
            if (!registrarEvento(usuario.getUsuarioId(), "VERIFICACION_MFA",
                    "ACEPTADO", "Código MFA verificado correctamente.")) {
                return Mensaje.crearError(CodigoError.ERROR_INTERNO);
            }
            TokenEmitido token = tokens.emitir(usuario, System.currentTimeMillis());

            Map<String, String> campos = new LinkedHashMap<>();
            campos.put(Mensaje.CAMPO_TOKEN, token.getToken());
            campos.put(Mensaje.CAMPO_EXPIRA_EN_MS,
                    Long.toString(token.getExpiraEnMs()));
            campos.put(Mensaje.CAMPO_USUARIO_ID,
                    Long.toString(usuario.getUsuarioId()));
            campos.put(Mensaje.CAMPO_NOMBRE_USUARIO,
                    usuario.getNombreUsuario());
            campos.put(Mensaje.CAMPO_ROL_CODIGO, usuario.getRolCodigo());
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
            REGISTRO.log(Level.SEVERE,
                    "No se pudo procesar la verificación MFA.", excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        } finally {
            if (codigo != null) {
                Arrays.fill(codigo, '\0');
            }
        }
    }

    private Mensaje cerrarSesion(Mensaje peticion) {
        String tokenRecibido = peticion.getCampo(Mensaje.CAMPO_TOKEN);
        long ahoraEpochMs = System.currentTimeMillis();
        Long usuarioId = null;

        try {
            Optional<Token> datosToken = tokens.validar(tokenRecibido, ahoraEpochMs);
            if (datosToken.isPresent()) {
                usuarioId = datosToken.get().getUsuarioId();
            }

            boolean revocado = tokens.revocar(
                    tokenRecibido, "CIERRE_SESION", ahoraEpochMs);
            if (!revocado) {
                if (!registrarEvento(usuarioId, "CIERRE_SESION", "RECHAZADO",
                        "No se pudo validar la sesión.")) {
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
            REGISTRO.log(Level.SEVERE,
                    "No se pudo procesar el cierre de sesión.", excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
    }

    private boolean registrarEvento(
            Long usuarioId, String accion, String resultado, String detalle) {
        try {
            bitacora.registrarEvento(usuarioId, accion, resultado, detalle,
                    System.currentTimeMillis());
            return true;
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(Level.SEVERE,
                    "No se pudo guardar un evento de sesión.", excepcion);
            return false;
        }
    }
}
