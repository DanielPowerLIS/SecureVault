package securevault.server.red;

import java.io.EOFException;
import java.io.IOException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Objects;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.comun.protocolo.CanalMensajes;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.ExcepcionProtocolo;
import securevault.comun.protocolo.Mensaje;

/**
 * Atiende una conexión en su propio hilo: recibe peticiones, las despacha y
 * envía las respuestas hasta que el otro extremo cierra, deja de enviar
 * durante {@link #TIEMPO_ESPERA_MS} o manda una trama inválida.
 */
final class AtencionConexion implements Runnable {

    /** Milisegundos sin recibir datos antes de cerrar la conexión. */
    static final int TIEMPO_ESPERA_MS = 30_000;

    private static final Logger REGISTRO = Logger.getLogger(AtencionConexion.class.getName());
    private static final String MENSAJE_CONEXION_NULA = "La conexión es obligatoria";
    private static final String MENSAJE_DESPACHADOR_NULO = "El despachador es obligatorio";
    private static final String MENSAJE_CONEXION_FALLIDA = "Se cerró una conexión por una falla de red";
    private static final String MENSAJE_FALLA_MANEJADOR = "Un manejador falló al atender una petición";

    private final Socket conexion;
    private final DespachadorMensajes despachador;

    /**
     * Prepara la atención de una conexión aceptada.
     *
     * @param conexion socket aceptado por el servidor
     * @param despachador despachador de peticiones
     */
    AtencionConexion(Socket conexion, DespachadorMensajes despachador) {
        this.conexion = Objects.requireNonNull(conexion, MENSAJE_CONEXION_NULA);
        this.despachador = Objects.requireNonNull(despachador, MENSAJE_DESPACHADOR_NULO);
    }

    /**
     * Atiende la conexión y la cierra al terminar. Una falla de red solo
     * afecta a esta conexión, así que se registra en el log del servidor y
     * el hilo termina sin avisar al cliente, que ya no está conectado.
     */
    @Override
    public void run() {
        try (Socket socket = conexion) {
            socket.setSoTimeout(TIEMPO_ESPERA_MS);
            atenderMensajes(new CanalMensajes(socket.getInputStream(), socket.getOutputStream()));
        } catch (IOException excepcion) {
            REGISTRO.log(Level.WARNING, MENSAJE_CONEXION_FALLIDA, excepcion);
        }
    }

    private void atenderMensajes(CanalMensajes canal) throws IOException {
        boolean conexionAbierta = true;
        while (conexionAbierta) {
            try {
                canal.enviar(responder(canal.recibir()));
            } catch (EOFException excepcion) {
                conexionAbierta = false;
            } catch (SocketTimeoutException excepcion) {
                conexionAbierta = false;
            } catch (ExcepcionProtocolo excepcion) {
                canal.enviar(Mensaje.crearError(CodigoError.MENSAJE_INVALIDO));
                conexionAbierta = false;
            }
        }
    }

    /**
     * Despacha la petición. Si un manejador falla de forma inesperada, el
     * detalle queda en el log del servidor y el cliente solo recibe
     * {@link CodigoError#ERROR_INTERNO}.
     */
    private Mensaje responder(Mensaje peticion) {
        Mensaje respuesta;
        try {
            respuesta = despachador.despachar(peticion);
        } catch (RuntimeException excepcion) {
            REGISTRO.log(Level.SEVERE, MENSAJE_FALLA_MANEJADOR, excepcion);
            respuesta = Mensaje.crearError(CodigoError.ERROR_INTERNO);
        }
        return respuesta;
    }
}
