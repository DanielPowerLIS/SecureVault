package securevault.proxy.red;

import java.io.IOException;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.util.Objects;
import securevault.comun.cifrado.FirmadorHmac;
import securevault.comun.protocolo.CanalMensajes;

/**
 *
 * @author Gabriel Hernández Martínez
 */
final class ReenvioConexion implements Runnable {

    private static final String MENSAJE_CLIENTE_NULO = "La conexión del cliente es obligatoria";
    private static final String MENSAJE_SERVIDOR_NULO = "La dirección del servidor es obligatoria";
    private static final String MENSAJE_FIRMADOR_NULO = "El firmador HMAC es obligatorio";

    private final Socket cliente;
    private final DireccionServidor servidor;
    private final FirmadorHmac firmador;

    /**
     * Guarda la conexión del cliente, la dirección del servidor central y el firmador.
     */
    ReenvioConexion(Socket cliente, DireccionServidor servidor, FirmadorHmac firmador) {
        this.cliente = Objects.requireNonNull(cliente, MENSAJE_CLIENTE_NULO);
        this.servidor = Objects.requireNonNull(servidor, MENSAJE_SERVIDOR_NULO);
        this.firmador = Objects.requireNonNull(firmador, MENSAJE_FIRMADOR_NULO);
    }

    /**
     * Pasa la petición firmada al servidor y la respuesta de regreso, sin leer su contenido.
     */
    @Override
    public void run() {
        try (Socket conexionCliente = cliente;
                Socket central = new Socket(servidor.getHost(), servidor.getPuerto())) {
            CanalMensajes canalCliente = new CanalMensajes(conexionCliente.getInputStream(), conexionCliente.getOutputStream());
            CanalMensajes canalCentral = new CanalMensajes(central.getInputStream(), central.getOutputStream());
            byte[] peticion = canalCliente.recibirTrama();
            canalCentral.enviarTrama(firmador.getAccessKeyId());
            canalCentral.enviarTrama(firmador.firmar(peticion));
            canalCentral.enviarTrama(peticion);
            canalCliente.enviarTrama(canalCentral.recibirTrama());
        } catch (IOException | GeneralSecurityException excepcion) {
            // TODO: registrar falla
        }
    }
}
