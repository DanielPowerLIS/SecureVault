package securevault.cliente.auditor;

import java.util.List;
import java.util.Objects;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;

/**
 *
 * @author Gabriel Hernández Martínez
 */
public final class AuditorControlador {

    private static final String MENSAJE_REGISTROS_NULOS = "La lista de registros es obligatoria";
    private static final String MENSAJE_ESTADO_NULO = "El mensaje de estado es obligatorio";

    @FXML
    private TableView<RegistroBitacora> tabla;

    @FXML
    private TableColumn<RegistroBitacora, String> columnaFecha;

    @FXML
    private TableColumn<RegistroBitacora, String> columnaUsuario;

    @FXML
    private TableColumn<RegistroBitacora, String> columnaAccion;

    @FXML
    private TableColumn<RegistroBitacora, EstadoIntegridad> columnaResultado;

    @FXML
    private Label estado;

    public void mostrarRegistros(List<RegistroBitacora> registros) {
        Objects.requireNonNull(registros, MENSAJE_REGISTROS_NULOS);
        tabla.setItems(FXCollections.observableArrayList(registros));
    }

    public void mostrarEstado(String mensaje) {
        estado.setText(Objects.requireNonNull(mensaje, MENSAJE_ESTADO_NULO));
    }

    @FXML
    private void initialize() {
        columnaFecha.setCellValueFactory(celda -> new ReadOnlyStringWrapper(celda.getValue().getFecha()));
        columnaUsuario.setCellValueFactory(celda -> new ReadOnlyStringWrapper(celda.getValue().getUsuario()));
        columnaAccion.setCellValueFactory(celda -> new ReadOnlyStringWrapper(celda.getValue().getAccion()));
        columnaResultado.setCellValueFactory(celda -> new ReadOnlyObjectWrapper<>(celda.getValue().getEstado()));
        columnaResultado.setCellFactory(columna -> new CeldaEstadoIntegridad());
    }

    @FXML
    private void consultarBitacora() {
        // TODO: consultar bitacora
    }

    @FXML
    private void auditarIntegridad() {
        // TODO: auditar
    }
}
