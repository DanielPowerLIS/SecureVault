package securevault.cliente.operador;

import java.io.IOException;
import java.util.Objects;
import securevault.comun.protocolo.CodigoError;

/**
 *
 * @author adair
 */
public final class ExcepcionConsultaOrdenes extends IOException {

    private static final long serialVersionUID = 1L;
    private final CodigoError codigoError;

    public ExcepcionConsultaOrdenes(CodigoError codigoError) {
        super(describirError(codigoError));
        this.codigoError = codigoError;
    }

    public CodigoError getCodigoError() {
        return codigoError;
    }

    private static String describirError(CodigoError codigoError) {
        Objects.requireNonNull(codigoError, "El código de error es obligatorio.");
        switch (codigoError) {
            case TOKEN_INVALIDO:
                return "La sesión ya no es válida. Inicia sesión de nuevo.";
            case PERMISO_DENEGADO:
                return "Tu sesión no permite realizar esta consulta de órdenes.";
            case ORDEN_NO_DISPONIBLE:
                return "La orden ya no está disponible para esta consulta. Actualiza la lista.";
            case INTEGRIDAD_ORDEN_INVALIDA:
                return "No se pudo verificar la integridad o la firma de la orden.";
            case TIPO_NO_SOPORTADO:
                return "El servidor todavía no atiende esta consulta.";
            default:
                return "El servidor no pudo completar la consulta de órdenes.";
        }
    }
}
