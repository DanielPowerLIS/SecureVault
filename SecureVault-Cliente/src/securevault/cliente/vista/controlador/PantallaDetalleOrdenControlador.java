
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
public class PantallaDetalleOrdenControlador implements Initializable {

    @FXML
    private Button botonVolver;
    @FXML
    private Label valorFolio;
    @FXML
    private Label valorEstado;
    @FXML
    private Label valorSolicitante;
    @FXML
    private Label valorFecha;
    @FXML
    private Label valorMonto;
    @FXML
    private Label valorBeneficiario;
    @FXML
    private Label valorDescripcion;
    @FXML
    private TableView<?> tablaDocumentos;
    @FXML
    private TableColumn<?, ?> columnaNombreDocumento;
    @FXML
    private TableColumn<?, ?> columnaTipoDocumento;
    @FXML
    private TableColumn<?, ?> columnaTamanoDocumento;
    @FXML
    private Label estado;
    @FXML
    private Button botonVerDocumento;
    @FXML
    private Button botonDescargarDocumento;
    @FXML
    private Button botonAutorizar;
    @FXML
    private Button botonRechazar;

    /**
     * Initializes the controller class.
     */
    @Override
    public void initialize(URL url, ResourceBundle rb) {
        // TODO
    }    
    
}
