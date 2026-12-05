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
import securevault.server.seguridad.ServicioTokenHmac;
import securevault.server.seguridad.Token;

/** Valida la sesión y el rol antes de delegar una operación protegida. */
public final class ManejadorProtegido implements ManejadorMensaje {

    private static final Logger REGISTRO =
            Logger.getLogger(ManejadorProtegido.class.getName());

    private final ServicioTokenHmac tokens;
    private final ManejadorMensaje manejador;
    private final Set<String> rolesPermitidos;

    public ManejadorProtegido(
            ServicioTokenHmac tokens,
            ManejadorMensaje manejador,
            Set<String> rolesPermitidos) {
        this.tokens = Objects.requireNonNull(tokens);
        this.manejador = Objects.requireNonNull(manejador);

        Objects.requireNonNull(rolesPermitidos);
        if (rolesPermitidos.isEmpty() || rolesPermitidos.contains(null)) {
            throw new IllegalArgumentException(
                    "Debe indicarse al menos un rol permitido.");
        }

        this.rolesPermitidos = Collections.unmodifiableSet(
                new HashSet<>(rolesPermitidos));
    }

    @Override
    public Mensaje atender(Mensaje peticion) {
        final Optional<Token> resultado;
        try {
            resultado = tokens.validar(
                    peticion.getCampo(Mensaje.CAMPO_TOKEN),
                    System.currentTimeMillis());
        } catch (SQLException | GeneralSecurityException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo validar el token de la petición.",
                    excepcion);
            return Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }

        if (!resultado.isPresent()) {
            return Mensaje.crearError(CodigoError.TOKEN_INVALIDO);
        }

        Token token = resultado.get();
        if (!rolesPermitidos.contains(token.getRolCodigo())) {
            return Mensaje.crearError(CodigoError.PERMISO_DENEGADO);
        }

        return manejador.atender(peticion);
    }
}
