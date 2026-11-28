package securevault.comun.cifrado;

/**
 * Indica que no se pudo cifrar o descifrar: datos alterados, datos
 * incompletos o algoritmo no disponible en la máquina virtual.
 */
public class ExcepcionCifrado extends Exception {

    private static final long serialVersionUID = 1L;

    /**
     * Crea la excepción con la descripción del problema.
     *
     * @param mensaje descripción del problema
     */
    public ExcepcionCifrado(String mensaje) {
        super(mensaje);
    }

    /**
     * Crea la excepción con la descripción del problema y su causa.
     *
     * @param mensaje descripción del problema
     * @param causa excepción de la API de criptografía
     */
    public ExcepcionCifrado(String mensaje, Throwable causa) {
        super(mensaje, causa);
    }
}
