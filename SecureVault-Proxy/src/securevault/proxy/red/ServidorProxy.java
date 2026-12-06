package securevault.proxy.red;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import securevault.comun.cifrado.FirmadorHmac;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public final class ServidorProxy {

    private static final int HILOS_DE_ATENCION = 32;
    private static final String MENSAJE_SERVIDOR_NULO = "La dirección del servidor es obligatoria";
    private static final String MENSAJE_FIRMADOR_NULO = "El firmador HMAC es obligatorio";

    private final int puerto;
    private final DireccionServidor servidor;
    private final FirmadorHmac firmador;
    private final ExecutorService hilos;

    /**
     * Prepara el proxy con su puerto, la dirección del servidor central y el firmador.
     */
    public ServidorProxy(int puerto, DireccionServidor servidor, FirmadorHmac firmador) {
        this.puerto = puerto;
        this.servidor = Objects.requireNonNull(servidor, MENSAJE_SERVIDOR_NULO);
        this.firmador = Objects.requireNonNull(firmador, MENSAJE_FIRMADOR_NULO);
        this.hilos = Executors.newFixedThreadPool(HILOS_DE_ATENCION);
    }

    /**
     * Abre el puerto y pasa cada cliente a un hilo que reenvía sus mensajes.
     */
    public void iniciar() throws IOException {
        try (ServerSocket socketServidor = new ServerSocket(puerto)) {
            while (!socketServidor.isClosed()) {
                Socket cliente = socketServidor.accept();
                // TODO: limitar peticiones por IP
                hilos.execute(new ReenvioConexion(cliente, servidor, firmador));
            }
        } finally {
            hilos.shutdown();
        }
    }
}
