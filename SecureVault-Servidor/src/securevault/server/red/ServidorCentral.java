package securevault.server.red;

import java.io.IOException;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

/**
 * Acepta conexiones y atiende cada una en un hilo del grupo.
 */
public final class ServidorCentral {

    private static final int HILOS_DE_ATENCION = 32;
    private static final String[] PROTOCOLOS_TLS = {"TLSv1.2"};
    private static final String MENSAJE_DESPACHADOR_NULO = "El despachador es obligatorio";

    private final int puerto;
    private final DespachadorMensajes despachador;
    private final SSLContext contextoTls;
    private final ExecutorService hilos;

    /**
     * Crea el servidor sin abrir todavía el puerto.
     *
     * @param puerto puerto TCP en el que escucha
     * @param despachador despachador con los manejadores ya registrados
     */
    public ServidorCentral(
            int puerto,
            DespachadorMensajes despachador,
            SSLContext contextoTls) {
        this.puerto = puerto;
        this.despachador = Objects.requireNonNull(despachador, MENSAJE_DESPACHADOR_NULO);
        this.contextoTls = Objects.requireNonNull(
                contextoTls, "El contexto TLS es obligatorio");
        this.hilos = Executors.newFixedThreadPool(HILOS_DE_ATENCION);
    }

    /**
     * Abre el puerto y acepta conexiones hasta que el proceso termina.
     *
     * @throws IOException si no se puede abrir el puerto o falla la aceptación
     */
    public void iniciar() throws IOException {
        try (SSLServerSocket servidor =
                (SSLServerSocket) contextoTls.getServerSocketFactory()
                        .createServerSocket(puerto)) {
            servidor.setEnabledProtocols(PROTOCOLOS_TLS);

            while (!servidor.isClosed()) {
                SSLSocket conexion = (SSLSocket) servidor.accept();
                conexion.setEnabledProtocols(PROTOCOLOS_TLS);
                hilos.execute(new AtencionConexion(conexion, despachador));
            }
        } finally {
            hilos.shutdown();
        }
    }
}
