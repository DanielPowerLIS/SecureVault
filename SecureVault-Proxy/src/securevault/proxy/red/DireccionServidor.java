package securevault.proxy.red;

import java.util.Objects;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public final class DireccionServidor {

    private static final int PUERTO_MINIMO = 1;
    private static final int PUERTO_MAXIMO = 65535;
    private static final String MENSAJE_HOST_NULO = "El host del servidor es obligatorio";
    private static final String MENSAJE_DIRECCION_INVALIDA = "La dirección del servidor no es válida";

    private final String host;
    private final int puerto;

    /**
     * Guarda el host y el puerto del servidor central si los dos son válidos.
     */
    public DireccionServidor(String host, int puerto) {
        Objects.requireNonNull(host, MENSAJE_HOST_NULO);
        boolean esHostVacio = host.trim().isEmpty();
        boolean esPuertoInvalido = puerto < PUERTO_MINIMO || puerto > PUERTO_MAXIMO;
        if (esHostVacio || esPuertoInvalido) {
            throw new IllegalArgumentException(MENSAJE_DIRECCION_INVALIDA);
        }
        this.host = host.trim();
        this.puerto = puerto;
    }

    public String getHost() {
        return host;
    }

    public int getPuerto() {
        return puerto;
    }
}
