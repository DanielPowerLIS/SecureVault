package securevault.server.red;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Collections;
import java.util.HashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.server.seguridad.ControlAcceso;
import securevault.server.seguridad.Token;

/** Valida la sesión y el rol antes de delegar una operación protegida. */
public final class ManejadorProtegido implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorProtegido.class.getName());

    private static final String RESULTADO_EXITOSO = "EXITOSO";
    private static final String RESULTADO_RECHAZADO = "RECHAZADO";
    private static final String RESULTADO_ERROR = "ERROR";
    private static final String DETALLE_EXITOSO = "Operación atendida.";
    private static final String DETALLE_TOKEN_INVALIDO = "Token inválido, vencido o revocado.";
    private static final String DETALLE_PERMISO_DENEGADO = "El rol no tiene permiso para la operación.";
    private static final String DETALLE_ERROR = "La operación no se completó.";

    private final ControlAcceso control;
    private final ManejadorMensaje manejador;
    private final Set<String> rolesPermitidos;

    public ManejadorProtegido(
            ControlAcceso control,
            ManejadorMensaje manejador,
            Set<String> rolesPermitidos) {
        this.control = Objects.requireNonNull(control);
        this.manejador = Objects.requireNonNull(manejador);

        Objects.requireNonNull(rolesPermitidos);
        if (rolesPermitidos.isEmpty() || rolesPermitidos.contains(null)) {
            throw new IllegalArgumentException(
                    "Debe indicarse al menos un rol permitido.");
        }

        this.rolesPermitidos = Collections.unmodifiableSet(
                new HashSet<>(rolesPermitidos));
    }

    /** Responde la petición y registra en la bitácora quién la hizo y cómo terminó. */
    @Override
    public Mensaje atender(Mensaje peticion) {
        final Optional<Token> resultado;
        try {
            resultado = control.getTokens().validar(
                    peticion.getCampo(Mensaje.CAMPO_TOKEN),
                    System.currentTimeMillis());
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo validar el token de la petición.",
                    excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }

        Mensaje respuesta = responder(peticion, resultado);
        Long usuarioId = resultado.map(Token::getUsuarioId).orElse(null);
        if (!registrarEvento(usuarioId, peticion, respuesta)) {
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
        return respuesta;
    }

    private Mensaje responder(Mensaje peticion, Optional<Token> resultado) {
        if (!resultado.isPresent()) {
            return Mensaje.crearError(CodigoError.TOKEN_INVALIDO);
        }

        Token token = resultado.get();
        if (!rolesPermitidos.contains(token.getRolCodigo())) {
            return Mensaje.crearError(CodigoError.PERMISO_DENEGADO);
        }

        return manejador.atender(peticion);
    }

    private boolean registrarEvento(
            Long usuarioId,
            Mensaje peticion,
            Mensaje respuesta) {
        try {
            control.getBitacora().registrarEvento(
                    usuarioId,
                    peticion.getTipo().name(),
                    resultadoDe(respuesta),
                    detalleDe(respuesta),
                    System.currentTimeMillis());
            return true;
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo guardar el evento de una operación protegida.",
                    excepcion);
            return false;
        }
    }

    private static String resultadoDe(Mensaje respuesta) {
        String resultado = RESULTADO_EXITOSO;
        if (respuesta.esError()) {
            switch (respuesta.getCodigoError()) {
                case TOKEN_INVALIDO:
                case PERMISO_DENEGADO:
                    resultado = RESULTADO_RECHAZADO;
                    break;
                default:
                    resultado = RESULTADO_ERROR;
                    break;
            }
        }
        return resultado;
    }

    private static String detalleDe(Mensaje respuesta) {
        String detalle = DETALLE_EXITOSO;
        if (respuesta.esError()) {
            switch (respuesta.getCodigoError()) {
                case TOKEN_INVALIDO:
                    detalle = DETALLE_TOKEN_INVALIDO;
                    break;
                case PERMISO_DENEGADO:
                    detalle = DETALLE_PERMISO_DENEGADO;
                    break;
                default:
                    detalle = DETALLE_ERROR;
                    break;
            }
        }
        return detalle;
    }
}
