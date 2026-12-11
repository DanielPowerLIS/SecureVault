package securevault.comun.cifrado;

public class ExcepcionCifrado extends Exception {

    private static final long serialVersionUID = 1L;

    public ExcepcionCifrado(String mensaje) {
        super(mensaje);
    }

    public ExcepcionCifrado(String mensaje, Throwable causa) {
        super(mensaje, causa);
    }
}
