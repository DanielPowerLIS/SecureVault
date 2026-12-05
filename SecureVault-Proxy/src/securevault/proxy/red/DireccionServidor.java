package securevault.proxy.red;

import java.util.Objects;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public final class DireccionServidor {

    private static final String MENSAJE_HOST_NULO = "El host del servidor es obligatorio";

    private final String host;
    private final int puerto;

    /**
     * Guarda el host y el puerto del servidor central.
     */
    public DireccionServidor(String host, int puerto) {
        // TODO: validar host y puerto
        this.host = Objects.requireNonNull(host, MENSAJE_HOST_NULO);
        this.puerto = puerto;
    }

    /**
     * Devuelve el host del servidor.
     */
    public String getHost() {
        return host;
    }

    /**
     * Devuelve el puerto del servidor.
     */
    public int getPuerto() {
        return puerto;
    }
}
