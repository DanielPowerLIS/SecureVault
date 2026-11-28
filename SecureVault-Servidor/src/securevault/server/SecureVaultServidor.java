package securevault.server;

import java.io.IOException;
import java.util.logging.Level;
import java.util.logging.Logger;
import securevault.server.red.DespachadorMensajes;
import securevault.server.red.ServidorCentral;

/**
 * Punto de entrada del servidor central. Registra un manejador por cada
 * tipo de mensaje y después abre el puerto.
 *
 * @author jdani
 */
public class SecureVaultServidor {

    /** Puerto local en el que el servidor central espera al proxy. */
    public static final int PUERTO = 5050;

    private static final Logger REGISTRO = Logger.getLogger(SecureVaultServidor.class.getName());
    private static final String MENSAJE_PUERTO_NO_DISPONIBLE = "El servidor central no pudo abrir el puerto o dejó de aceptar conexiones";

    /**
     * @param args the command line arguments
     */
    public static void main(String[] args) {
        DespachadorMensajes despachador = new DespachadorMensajes();
        ServidorCentral servidor = new ServidorCentral(PUERTO, despachador);
        try {
            servidor.iniciar();
        } catch (IOException excepcion) {
            REGISTRO.log(Level.SEVERE, MENSAJE_PUERTO_NO_DISPONIBLE, excepcion);
        }
    }
}
