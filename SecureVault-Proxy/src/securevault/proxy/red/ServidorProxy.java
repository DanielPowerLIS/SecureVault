package securevault.proxy.red;

import java.io.IOException;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import securevault.comun.protocolo.CanalMensajes;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public final class ServidorProxy {

    private static final int HILOS_DE_ATENCION = 32;
    private static final String MENSAJE_SERVIDOR_NULO = "La dirección del servidor es obligatoria";
    private static final String[] PROTOCOLOS_TLS = {"TLSv1.2"};
    private static final Logger REGISTRO =
            Logger.getLogger(ServidorProxy.class.getName());

    private final int puerto;
    private final DireccionServidor servidor;
    private final SSLContext contextoTls;
    private final ExecutorService hilos;

    /**
     * Prepara el proxy con su puerto y la dirección del servidor central.
     */
    public ServidorProxy(
            int puerto,
            DireccionServidor servidor,
            SSLContext contextoTls) {
        this.puerto = puerto;
        this.servidor = Objects.requireNonNull(servidor, MENSAJE_SERVIDOR_NULO);
        this.contextoTls = Objects.requireNonNull(
                contextoTls, "El contexto TLS es obligatorio");
        this.hilos = Executors.newFixedThreadPool(HILOS_DE_ATENCION);
    }

    /**
     * Abre el puerto y recibe clientes.
     */
    public void iniciar() throws IOException {
        try (SSLServerSocket socketServidor =
                (SSLServerSocket) contextoTls.getServerSocketFactory()
                        .createServerSocket(puerto)) {
            socketServidor.setEnabledProtocols(PROTOCOLOS_TLS);

            while (!socketServidor.isClosed()) {
                final SSLSocket cliente =
                        (SSLSocket) socketServidor.accept();
                cliente.setEnabledProtocols(PROTOCOLOS_TLS);
            hilos.execute(() -> atender(cliente));
            }
        } finally {
            hilos.shutdown();
        }
    }

    /**
     * Retransmite una petición y su respuesta sin interpretar sus campos.
     */
    private void atender(SSLSocket conexionCliente) {
        byte[] solicitud = null;
        byte[] respuesta = null;

        try (SSLSocket cliente = conexionCliente) {
            cliente.startHandshake();

            try (SSLSocket central = (SSLSocket) contextoTls
                    .getSocketFactory().createSocket(
                    servidor.getHost(), servidor.getPuerto())) {

                central.setEnabledProtocols(PROTOCOLOS_TLS);

                SSLParameters parametros = central.getSSLParameters();
                parametros.setEndpointIdentificationAlgorithm("HTTPS");
                central.setSSLParameters(parametros);
                central.startHandshake();

                CanalMensajes canalCliente = new CanalMensajes(
                        cliente.getInputStream(), cliente.getOutputStream());
                CanalMensajes canalCentral = new CanalMensajes(
                        central.getInputStream(), central.getOutputStream());

                solicitud = canalCliente.recibirTrama();
                canalCentral.enviarTrama(solicitud);

                respuesta = canalCentral.recibirTrama();
                canalCliente.enviarTrama(respuesta);
            }
        } catch (IOException excepcion) {
            REGISTRO.log(
                    Level.WARNING,
                    "No se pudo retransmitir una petición entre cliente y servidor.",
                    excepcion);
        } finally {
            if (solicitud != null) {
                Arrays.fill(solicitud, (byte) 0);
            }
            if (respuesta != null) {
                Arrays.fill(respuesta, (byte) 0);
            }
        }
    }
}
