package securevault.server.seguridad;

import java.util.Objects;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public final class ControlAcceso {

    private static final String MENSAJE_TOKENS_NULOS = "El servicio de tokens no puede ser nulo";
    private static final String MENSAJE_BITACORA_NULA = "El servicio de bitácora no puede ser nulo";

    private final ServicioTokenHmac tokens;
    private final ServicioBitacora bitacora;

    /**
     * Junta los servicios que validan la sesión y registran cada operación.
     */
    public ControlAcceso(ServicioTokenHmac tokens, ServicioBitacora bitacora) {
        this.tokens = Objects.requireNonNull(tokens, MENSAJE_TOKENS_NULOS);
        this.bitacora = Objects.requireNonNull(bitacora, MENSAJE_BITACORA_NULA);
    }

    public ServicioTokenHmac getTokens() {
        return tokens;
    }

    public ServicioBitacora getBitacora() {
        return bitacora;
    }
}
