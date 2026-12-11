package securevault.comun.protocolo;

import java.io.IOException;

public class ExcepcionProtocolo extends IOException {

    private static final long serialVersionUID = 1L;

    public ExcepcionProtocolo(String mensaje) {
        super(mensaje);
    }

    public ExcepcionProtocolo(String mensaje, Throwable causa) {
        super(mensaje, causa);
    }
}
