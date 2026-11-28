package securevault.server.red;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Acepta conexiones en la interfaz local y atiende cada una en un hilo del
 * grupo. Solo escucha en la dirección de loopback para que nadie fuera de la
 * máquina llegue al servidor sin pasar por el proxy.
 */
public final class ServidorCentral {

    private static final int HILOS_DE_ATENCION = 32;
    private static final int CONEXIONES_EN_ESPERA = 50;
    private static final String MENSAJE_DESPACHADOR_NULO = "El despachador es obligatorio";

    private final int puerto;
    private final DespachadorMensajes despachador;
    private final ExecutorService hilos;

    /**
     * Crea el servidor sin abrir todavía el puerto.
     *
     * @param puerto puerto TCP en el que escucha
     * @param despachador despachador con los manejadores ya registrados
     */
    public ServidorCentral(int puerto, DespachadorMensajes despachador) {
        this.puerto = puerto;
        this.despachador = Objects.requireNonNull(despachador, MENSAJE_DESPACHADOR_NULO);
        this.hilos = Executors.newFixedThreadPool(HILOS_DE_ATENCION);
    }

    /**
     * Abre el puerto y acepta conexiones hasta que el proceso termina.
     *
     * @throws IOException si no se puede abrir el puerto o falla la aceptación
     */
    public void iniciar() throws IOException {
        try (ServerSocket servidor = new ServerSocket(puerto, CONEXIONES_EN_ESPERA, InetAddress.getLoopbackAddress())) {
            while (!servidor.isClosed()) {
                Socket conexion = servidor.accept();
                hilos.execute(new AtencionConexion(conexion, despachador));
            }
        } finally {
            hilos.shutdown();
        }
    }
}
