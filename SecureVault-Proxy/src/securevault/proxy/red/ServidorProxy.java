package securevault.proxy.red;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.cifrado.FirmadorHmac;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public final class ServidorProxy {

    private static final Logger REGISTRO = Logger.getLogger(ServidorProxy.class.getName());
    private static final int HILOS_DE_ATENCION = 32;
    private static final int CLIENTES_EN_ESPERA = 100;
    private static final int PETICIONES_POR_SEGUNDO = 10;
    private static final String MENSAJE_SERVIDOR_NULO = "La dirección del servidor es obligatoria";
    private static final String MENSAJE_FIRMADOR_NULO = "El firmador HMAC es obligatorio";
    private static final String MENSAJE_LIMITE_EXCEDIDO = "Se rechazó una conexión por exceder el límite de peticiones: ";
    private static final String MENSAJE_PROXY_SATURADO = "Se rechazó una conexión porque no hay hilos ni lugar en la cola";
    private static final String MENSAJE_CIERRE_FALLIDO = "No se pudo cerrar una conexión rechazada";

    private final int puerto;
    private final DireccionServidor servidor;
    private final FirmadorHmac firmador;
    private final LimitadorPeticiones limitador;
    private final ExecutorService hilos;

    /**
     * Prepara el proxy con su puerto, la dirección del servidor central y el firmador.
     */
    public ServidorProxy(int puerto, DireccionServidor servidor, FirmadorHmac firmador) {
        this.puerto = puerto;
        this.servidor = Objects.requireNonNull(servidor, MENSAJE_SERVIDOR_NULO);
        this.firmador = Objects.requireNonNull(firmador, MENSAJE_FIRMADOR_NULO);
        this.limitador = new LimitadorPeticiones(PETICIONES_POR_SEGUNDO);
        this.hilos = new ThreadPoolExecutor(HILOS_DE_ATENCION, HILOS_DE_ATENCION, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(CLIENTES_EN_ESPERA));
    }

    /**
     * Abre el puerto y pasa a un hilo cada cliente que no excede el límite de peticiones.
     */
    public void iniciar() throws IOException {
        try (ServerSocket socketServidor = new ServerSocket(puerto)) {
            while (!socketServidor.isClosed()) {
                Socket cliente = socketServidor.accept();
                String ip = cliente.getInetAddress().getHostAddress();
                if (limitador.permitir(ip)) {
                    entregar(cliente);
                } else {
                    REGISTRO.log(Level.WARNING, MENSAJE_LIMITE_EXCEDIDO + ip);
                    cerrar(cliente);
                }
            }
        } finally {
            hilos.shutdown();
        }
    }

    /**
     * Da el cliente a un hilo; si la cola está llena, lo cierra.
     */
    private void entregar(Socket cliente) {
        try {
            hilos.execute(new ReenvioConexion(cliente, servidor, firmador));
        } catch (RejectedExecutionException excepcion) {
            REGISTRO.log(Level.WARNING, MENSAJE_PROXY_SATURADO);
            cerrar(cliente);
        }
    }

    /**
     * Cierra una conexión que no se va a atender.
     */
    private static void cerrar(Socket cliente) {
        try {
            cliente.close();
        } catch (IOException excepcion) {
            REGISTRO.log(Level.FINE, MENSAJE_CIERRE_FALLIDO, excepcion);
        }
    }
}
