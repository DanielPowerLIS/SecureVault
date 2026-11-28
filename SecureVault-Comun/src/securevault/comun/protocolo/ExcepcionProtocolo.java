package securevault.comun.protocolo;

import java.io.IOException;

/**
 * Indica que una trama o un mensaje recibido no respeta el formato del
 * protocolo: longitud fuera de rango, datos incompletos o tipo desconocido.
 */
public class ExcepcionProtocolo extends IOException {

    private static final long serialVersionUID = 1L;

    /**
     * Crea la excepción con la descripción del problema.
     *
     * @param mensaje descripción del problema en el formato
     */
    public ExcepcionProtocolo(String mensaje) {
        super(mensaje);
    }

    /**
     * Crea la excepción con la descripción del problema y su causa.
     *
     * @param mensaje descripción del problema en el formato
     * @param causa excepción que detectó el problema
     */
    public ExcepcionProtocolo(String mensaje, Throwable causa) {
        super(mensaje, causa);
    }
}
