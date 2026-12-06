package securevault.proxy.red;

import java.io.IOException;
import java.net.Socket;
import java.util.Objects;
import securevault.comun.protocolo.CanalMensajes;

/**
 *
 * @author Gabriel Hernández Martínez
 */
final class ReenvioConexion implements Runnable {

    private static final String MENSAJE_CLIENTE_NULO = "La conexión del cliente es obligatoria";
    private static final String MENSAJE_SERVIDOR_NULO = "La dirección del servidor es obligatoria";

    private final Socket cliente;
    private final DireccionServidor servidor;

    /**
     * Guarda la conexión del cliente y la dirección del servidor central.
     */
    ReenvioConexion(Socket cliente, DireccionServidor servidor) {
        this.cliente = Objects.requireNonNull(cliente, MENSAJE_CLIENTE_NULO);
        this.servidor = Objects.requireNonNull(servidor, MENSAJE_SERVIDOR_NULO);
    }

    /**
     * Pasa la petición del cliente al servidor y la respuesta de regreso, sin leer su contenido.
     */
    @Override
    public void run() {
        try (Socket conexionCliente = cliente;
                Socket central = new Socket(servidor.getHost(), servidor.getPuerto())) {
            CanalMensajes canalCliente = new CanalMensajes(conexionCliente.getInputStream(), conexionCliente.getOutputStream());
            CanalMensajes canalCentral = new CanalMensajes(central.getInputStream(), central.getOutputStream());
            // TODO: firmar con HMAC
            canalCentral.enviarTrama(canalCliente.recibirTrama());
            canalCliente.enviarTrama(canalCentral.recibirTrama());
        } catch (IOException excepcion) {
            // TODO: registrar falla
        }
    }
}
