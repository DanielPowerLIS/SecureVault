package securevault.cliente.red;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.Objects;
import securevault.comun.protocolo.CanalMensajes;
import securevault.comun.protocolo.Mensaje;

/**
 * Conexión por socket con el proxy. Abre una conexión por petición y la
 * cierra al recibir la respuesta, así ninguna conexión queda abierta entre
 * peticiones ni se comparte entre hilos.
 */
public final class ConexionSocket implements ConexionServidor {

    private static final int TIEMPO_CONEXION_MS = 5_000;
    private static final int TIEMPO_RESPUESTA_MS = 15_000;
    private static final String MENSAJE_HOST_NULO = "El host del proxy es obligatorio";
    private static final String MENSAJE_PETICION_NULA = "La petición es obligatoria";

    private final String host;
    private final int puerto;

    /**
     * Crea la conexión con la dirección del proxy.
     *
     * @param host nombre o IP del proxy
     * @param puerto puerto TCP del proxy
     */
    public ConexionSocket(String host, int puerto) {
        this.host = Objects.requireNonNull(host, MENSAJE_HOST_NULO);
        this.puerto = puerto;
    }

    @Override
    public Mensaje enviar(Mensaje peticion) throws IOException {
        Objects.requireNonNull(peticion, MENSAJE_PETICION_NULA);
        Mensaje respuesta;
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, puerto), TIEMPO_CONEXION_MS);
            socket.setSoTimeout(TIEMPO_RESPUESTA_MS);
            CanalMensajes canal = new CanalMensajes(socket.getInputStream(), socket.getOutputStream());
            canal.enviar(peticion);
            respuesta = canal.recibir();
        }
        return respuesta;
    }
}
