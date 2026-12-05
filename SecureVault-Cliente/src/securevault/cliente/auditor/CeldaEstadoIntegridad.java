package securevault.cliente.auditor;

import javafx.scene.control.TableCell;
import javafx.scene.paint.Color;

/**
 *
 * @author Gabriel Hernández Martínez
 */
final class CeldaEstadoIntegridad extends TableCell<RegistroBitacora, EstadoIntegridad> {

    private static final String TEXTO_VERIFICADO = "✓ Verificado";
    private static final String TEXTO_CORROMPIDO = "✗ Corrompido";
    private static final String TEXTO_SIN_AUDITAR = "Sin auditar";

    @Override
    protected void updateItem(EstadoIntegridad estado, boolean vacia) {
        super.updateItem(estado, vacia);
        boolean sinEstado = vacia || estado == null;
        if (sinEstado) {
            setText(null);
        } else {
            setText(textoDe(estado));
            setTextFill(colorDe(estado));
        }
    }

    private static String textoDe(EstadoIntegridad estado) {
        String texto;
        switch (estado) {
            case VERIFICADO:
                texto = TEXTO_VERIFICADO;
                break;
            case CORROMPIDO:
                texto = TEXTO_CORROMPIDO;
                break;
            default:
                texto = TEXTO_SIN_AUDITAR;
                break;
        }
        return texto;
    }

    private static Color colorDe(EstadoIntegridad estado) {
        Color color;
        switch (estado) {
            case VERIFICADO:
                color = Color.GREEN;
                break;
            case CORROMPIDO:
                color = Color.RED;
                break;
            default:
                color = Color.GRAY;
                break;
        }
        return color;
    }
}
