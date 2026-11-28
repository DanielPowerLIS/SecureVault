package securevault.cliente.red;

import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.function.Consumer;
import javafx.concurrent.Task;
import securevault.comun.protocolo.Mensaje;

/**
 * Envía peticiones fuera del hilo de JavaFX para que la interfaz no se
 * congele mientras espera al servidor. Las funciones de respuesta y de falla
 * corren en el hilo de JavaFX, así que pueden actualizar controles
 * directamente.
 */
public final class EjecutorPeticiones {

    private static final String MENSAJE_CONEXION_NULA = "La conexión es obligatoria";
    private static final String MENSAJE_PETICION_NULA = "La petición es obligatoria";
    private static final String MENSAJE_RESPUESTA_NULA = "La función de respuesta es obligatoria";
    private static final String MENSAJE_FALLA_NULA = "La función de falla es obligatoria";

    private final ConexionServidor conexion;
    private final ExecutorService hilos;

    /**
     * Crea el ejecutor sobre una conexión.
     *
     * @param conexion conexión con el servidor
     */
    public EjecutorPeticiones(ConexionServidor conexion) {
        this.conexion = Objects.requireNonNull(conexion, MENSAJE_CONEXION_NULA);
        this.hilos = Executors.newCachedThreadPool(new FabricaHilosSecundarios());
    }

    /**
     * Envía una petición en segundo plano.
     *
     * @param peticion mensaje para el servidor
     * @param alResponder recibe la respuesta del servidor, exitosa o con código de error
     * @param alFallar recibe la excepción si no hubo conexión con el proxy
     */
    public void enviar(Mensaje peticion, Consumer<Mensaje> alResponder, Consumer<Throwable> alFallar) {
        Objects.requireNonNull(peticion, MENSAJE_PETICION_NULA);
        Objects.requireNonNull(alResponder, MENSAJE_RESPUESTA_NULA);
        Objects.requireNonNull(alFallar, MENSAJE_FALLA_NULA);
        Task<Mensaje> tarea = new Task<Mensaje>() {
            @Override
            protected Mensaje call() throws Exception {
                return conexion.enviar(peticion);
            }
        };
        tarea.setOnSucceeded(evento -> alResponder.accept(tarea.getValue()));
        tarea.setOnFailed(evento -> alFallar.accept(tarea.getException()));
        hilos.execute(tarea);
    }

    /**
     * Crea hilos secundarios para que la aplicación pueda cerrarse aunque
     * quede una petición esperando respuesta.
     */
    private static final class FabricaHilosSecundarios implements ThreadFactory {

        @Override
        public Thread newThread(Runnable tarea) {
            Thread hilo = new Thread(tarea);
            hilo.setDaemon(true);
            return hilo;
        }
    }
}
