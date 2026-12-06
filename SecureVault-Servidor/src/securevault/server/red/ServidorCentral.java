package securevault.server.red;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import securevault.comun.cifrado.FirmadorHmac;

/**
 * Acepta conexiones y atiende cada una en un hilo del grupo.
 */
public final class ServidorCentral {

    private static final int HILOS_DE_ATENCION = 32;
    private static final String MENSAJE_DESPACHADOR_NULO = "El despachador es obligatorio";
    private static final String MENSAJE_FIRMADOR_NULO = "El firmador HMAC es obligatorio";

    private final int puerto;
    private final DespachadorMensajes despachador;
    private final FirmadorHmac firmador;
    private final ExecutorService hilos;

    /**
     * Crea el servidor sin abrir todavía el puerto.
     *
     * @param puerto puerto TCP en el que escucha
     * @param despachador despachador con los manejadores ya registrados
     * @param firmador firmador con la llave compartida con el proxy
     */
    public ServidorCentral(int puerto, DespachadorMensajes despachador, FirmadorHmac firmador) {
        this.puerto = puerto;
        this.despachador = Objects.requireNonNull(despachador, MENSAJE_DESPACHADOR_NULO);
        this.firmador = Objects.requireNonNull(firmador, MENSAJE_FIRMADOR_NULO);
        this.hilos = Executors.newFixedThreadPool(HILOS_DE_ATENCION);
    }

    /**
     * Abre el puerto y acepta conexiones hasta que el proceso termina.
     *
     * @throws IOException si no se puede abrir el puerto o falla la aceptación
     */
    public void iniciar() throws IOException {
        try (ServerSocket servidor = new ServerSocket(puerto)) {
            while (!servidor.isClosed()) {
                Socket conexion = servidor.accept();
                hilos.execute(new AtencionConexion(conexion, despachador, firmador));
            }
        } finally {
            hilos.shutdown();
        }
    }
}
