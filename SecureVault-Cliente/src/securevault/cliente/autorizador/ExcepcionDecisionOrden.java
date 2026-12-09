package securevault.cliente.autorizador;

import java.io.IOException;
import java.util.Objects;
import securevault.comun.protocolo.CodigoError;

/**
 *
 * @author adair
 */
public final class ExcepcionDecisionOrden extends IOException {

    private static final long serialVersionUID = 1L;
    private final CodigoError codigoError;

    public ExcepcionDecisionOrden(CodigoError codigoError) {
        super(describirError(Objects.requireNonNull(codigoError)));
        this.codigoError = codigoError;
    }

    public CodigoError getCodigoError() {
        return codigoError;
    }

    private static String describirError(CodigoError codigo) {
        switch (codigo) {
            case TOKEN_INVALIDO:
                return "La sesión ya no es válida. Inicia sesión de nuevo.";
            case PERMISO_DENEGADO:
                return "Tu sesión no permite decidir sobre esta orden.";
            case LLAVE_PUBLICA_NO_REGISTRADA:
                return "Primero registra tu llave pública de firma.";
            case ORDEN_NO_DISPONIBLE:
                return "La orden ya no está disponible para decidir. Actualiza las órdenes pendientes.";
            case INTEGRIDAD_ORDEN_INVALIDA:
                return "No se pudo verificar la integridad o la firma del solicitante.";
            case FIRMA_INVALIDA:
                return "La firma de la decisión no coincide con la llave pública registrada.";
            case AUTENTICACION_INVALIDA:
                return "El código MFA no es válido o ya venció. Revísalo o solicita uno nuevo.";
            case TIPO_NO_SOPORTADO:
                return "El servidor todavía no atiende esta operación.";
            default:
                return "El servidor no pudo completar la operación de decisión.";
        }
    }
}
