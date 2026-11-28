package securevault.cliente.red;

import java.io.IOException;
import securevault.comun.protocolo.Mensaje;

/**
 * Envía peticiones al servidor central a través del proxy. Las pantallas
 * dependen de esta interfaz y no de los sockets, así que el canal cifrado
 * puede reemplazar la conexión sin cambiar las pantallas.
 */
public interface ConexionServidor {

    /**
     * Envía una petición y espera la respuesta. Bloquea el hilo que la
     * llama, por eso las pantallas la usan a través de {@link EjecutorPeticiones}.
     *
     * @param peticion mensaje para el servidor
     * @return respuesta del servidor, exitosa o con código de error
     * @throws IOException si no hay conexión con el proxy o se corta a la mitad
     */
    Mensaje enviar(Mensaje peticion) throws IOException;
}
