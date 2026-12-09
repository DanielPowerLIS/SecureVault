package securevault.cliente.vista.controlador;

import java.net.URL;
import java.util.ResourceBundle;
import javafx.fxml.FXML;
import javafx.fxml.Initializable;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;

/**
 * FXML Controller class
 *
 * @author jdani
 */
public class PantallaAutorizadorControlador implements Initializable {

    @FXML
    private Button botonActualizar;
    @FXML
    private Button botonCerrarSesion;
    @FXML
    private TableView<?> tablaOrdenes;
    @FXML
    private TableColumn<?, ?> columnaFolio;
    @FXML
    private TableColumn<?, ?> columnaFecha;
    @FXML
    private TableColumn<?, ?> columnaMonto;
    @FXML
    private TableColumn<?, ?> columnaBeneficiario;
    @FXML
    private TableColumn<?, ?> columnaDescripcion;
    @FXML
    private Label estado;
    @FXML
    private Button botonVerDetalle;

    /**
     * Initializes the controller class.
     */
    @Override
    public void initialize(URL url, ResourceBundle rb) {
        // TODO
    }    
    
}
