package securevault.cliente.red;

import java.io.IOException;
import java.util.Objects;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import securevault.comun.protocolo.CanalMensajes;
import securevault.comun.protocolo.Mensaje;

/**
 * Conexión por socket con el proxy. Abre una conexión por petición y la
 * cierra al recibir la respuesta, así ninguna conexión queda abierta entre
 * peticiones ni se comparte entre hilos.
 */
public final class ConexionSocket implements ConexionServidor {

    private static final String MENSAJE_HOST_NULO = "El host del proxy es obligatorio";
    private static final String MENSAJE_PETICION_NULA = "La petición es obligatoria";

    private final String host;
    private final int puerto;
    private final SSLContext contextoTls;

    /**
     * Crea la conexión con la dirección del proxy.
     *
     * @param host nombre o IP del proxy
     * @param puerto puerto TCP del proxy
     * @param contextoTls contexto con el almacén de confianza del proxy
     */
    public ConexionSocket(String host, int puerto, SSLContext contextoTls) {
        this.host = Objects.requireNonNull(host, MENSAJE_HOST_NULO);
        this.puerto = puerto;
        this.contextoTls = Objects.requireNonNull(
                contextoTls, "El contexto TLS es obligatorio");
    }

    @Override
    public Mensaje enviar(Mensaje peticion) throws IOException {
        Objects.requireNonNull(peticion, MENSAJE_PETICION_NULA);
        Mensaje respuesta;
        try (SSLSocket socket =
                (SSLSocket) contextoTls.getSocketFactory()
                        .createSocket(host, puerto)) {
            socket.setEnabledProtocols(new String[]{"TLSv1.2"});

            SSLParameters parametros = socket.getSSLParameters();
            parametros.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(parametros);

            socket.startHandshake();

            CanalMensajes canal = new CanalMensajes(socket.getInputStream(), socket.getOutputStream());
            canal.enviar(peticion);
            respuesta = canal.recibir();
        }
        return respuesta;
    }
}
