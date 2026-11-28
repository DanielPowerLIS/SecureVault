package securevault.server.red;

import securevault.comun.protocolo.Mensaje;

/**
 * Atiende un tipo de petición. Cada funcionalidad del servidor implementa
 * esta interfaz y se registra en {@link DespachadorMensajes} con su
 * {@link securevault.comun.protocolo.TipoMensaje}.
 */
public interface ManejadorMensaje {

    /**
     * Atiende una petición y construye la respuesta para el cliente.
     *
     * @param peticion mensaje recibido del proxy
     * @return respuesta exitosa o {@link Mensaje#crearError} con el código correspondiente
     */
    Mensaje atender(Mensaje peticion);
}
