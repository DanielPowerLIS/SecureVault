package securevault.cliente.operador;

import java.io.IOException;

/**
 *
 * @author adair
 */
public final class ExcepcionRegistroNoConfirmado extends IOException {

    private static final long serialVersionUID = 1L;
    private static final String MENSAJE =
            "No se pudo confirmar el registro de la orden. "
            + "Consulta tus órdenes antes de intentar enviarla nuevamente.";

    public ExcepcionRegistroNoConfirmado() {
        super(MENSAJE);
    }

    public ExcepcionRegistroNoConfirmado(Throwable causa) {
        super(MENSAJE, causa);
    }
}
