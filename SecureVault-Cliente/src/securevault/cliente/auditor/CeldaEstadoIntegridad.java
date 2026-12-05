package securevault.cliente.auditor;

import javafx.scene.control.TableCell;

/**
 *
 * @author Gabriel Hernández Martínez
 */
final class CeldaEstadoIntegridad extends TableCell<RegistroBitacora, EstadoIntegridad> {

    private static final String TEXTO_VERIFICADO = "✓ Verificado";
    private static final String TEXTO_CORROMPIDO = "✗ Corrompido";
    private static final String TEXTO_SIN_AUDITAR = "Sin auditar";
    private static final String CLASE_VERIFICADO = "verificado";
    private static final String CLASE_CORROMPIDO = "corrompido";
    private static final String CLASE_SIN_AUDITAR = "sin-auditar";

    /**
     * Pinta el resultado con su texto y su color.
     */
    @Override
    protected void updateItem(EstadoIntegridad estado, boolean vacia) {
        super.updateItem(estado, vacia);
        getStyleClass().removeAll(CLASE_VERIFICADO, CLASE_CORROMPIDO, CLASE_SIN_AUDITAR);
        boolean sinEstado = vacia || estado == null;
        if (sinEstado) {
            setText(null);
        } else {
            setText(textoDe(estado));
            getStyleClass().add(claseDe(estado));
        }
    }

    /**
     * Devuelve el texto que se ve en la celda.
     */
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

    /**
     * Devuelve la clase de estilo que le da el color.
     */
    private static String claseDe(EstadoIntegridad estado) {
        String clase;
        switch (estado) {
            case VERIFICADO:
                clase = CLASE_VERIFICADO;
                break;
            case CORROMPIDO:
                clase = CLASE_CORROMPIDO;
                break;
            default:
                clase = CLASE_SIN_AUDITAR;
                break;
        }
        return clase;
    }
}
