package securevault.server.red;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Acepta conexiones y atiende cada una en un hilo del grupo.
 */
public final class ServidorCentral {

    private static final int HILOS_DE_ATENCION = 32;
    private static final String MENSAJE_DESPACHADOR_NULO = "El despachador es obligatorio";
    private static final String MENSAJE_LLAVES_NULAS = "Las llaves del servidor son obligatorias";

    private final int puerto;
    private final DespachadorMensajes despachador;
    private final LlavesServidor llaves;
    private final ExecutorService hilos;

    /**
     * Crea el servidor sin abrir todavía el puerto.
     *
     * @param puerto puerto TCP en el que escucha
     * @param despachador despachador con los manejadores ya registrados
     * @param llaves firmador HMAC compartido con el proxy y llave privada RSA
     */
    public ServidorCentral(int puerto, DespachadorMensajes despachador, LlavesServidor llaves) {
        this.puerto = puerto;
        this.despachador = Objects.requireNonNull(despachador, MENSAJE_DESPACHADOR_NULO);
        this.llaves = Objects.requireNonNull(llaves, MENSAJE_LLAVES_NULAS);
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
                hilos.execute(new AtencionConexion(conexion, despachador, llaves));
            }
        } finally {
            finalizarPeticiones();
        }
    }

    /** Espera el trabajo activo antes de que el llamador libere sus recursos. */
    private void finalizarPeticiones() {
        hilos.shutdown();
        boolean interrumpido = false;

        try {
            while (!hilos.isTerminated()) {
                try {
                    hilos.awaitTermination(1, TimeUnit.SECONDS);
                } catch (InterruptedException excepcion) {
                    // Conservamos la interrupción, pero primero terminan las peticiones.
                    interrumpido = true;
                }
            }
        } finally {
            if (interrumpido) {
                Thread.currentThread().interrupt();
            }
        }
    }

}

