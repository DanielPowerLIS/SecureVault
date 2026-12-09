package securevault.cliente.autorizador;

import java.io.IOException;

/**
 *
 * @author adair
 */
public final class ExcepcionDecisionNoConfirmada extends IOException {

    private static final long serialVersionUID = 1L;

    public ExcepcionDecisionNoConfirmada(Throwable causa) {
        super("No se pudo confirmar el resultado de la decisión. "
                + "Comprueba el estado de la orden antes de intentar decidir nuevamente.", causa);
    }
}
