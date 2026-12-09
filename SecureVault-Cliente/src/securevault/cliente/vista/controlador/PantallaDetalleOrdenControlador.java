package securevault.cliente.vista.controlador;

import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Objects;
import java.util.ResourceBundle;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.fxml.Initializable;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import javafx.stage.WindowEvent;
import securevault.cliente.operador.ExcepcionConsultaOrdenes;
import securevault.cliente.operador.GuardadorDocumentoRespaldo;
import securevault.cliente.operador.ServicioConsultaDetalleOrden;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.protocolo.CodigoError;

/**
 * FXML Controller class
 *
 * @author jdani
 */
public class PantallaDetalleOrdenControlador implements Initializable {

    private static final DateTimeFormatter FORMATO_FECHA =
            DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")
                    .withZone(ZoneId.systemDefault());

    @FXML private Button botonVolver;
    @FXML private Label valorFolio;
    @FXML private Label valorEstado;
    @FXML private Label valorSolicitante;
    @FXML private Label valorFecha;
    @FXML private Label valorMonto;
    @FXML private Label valorBeneficiario;
    @FXML private Label valorDescripcion;
    @FXML private TableView<DocumentoRespaldo> tablaDocumentos;
    @FXML private TableColumn<DocumentoRespaldo, String> columnaNombreDocumento;
    @FXML private TableColumn<DocumentoRespaldo, String> columnaTipoDocumento;
    @FXML private TableColumn<DocumentoRespaldo, String> columnaTamanoDocumento;
    @FXML private Label estado;
    @FXML private Button botonVerDocumento;
    @FXML private Button botonDescargarDocumento;
    @FXML private Button botonAutorizar;
    @FXML private Button botonRechazar;

    private ConexionServidor conexion;
    private SesionUsuario sesion;
    private Folio folio;
    private DetalleOrden detalle;
    private boolean soloPendientes;
    private boolean consultaIniciada;
    private boolean consultaEnCurso;
    private boolean descargaEnCurso;
    private boolean sesionRechazada;
    private boolean ventanaCerrada;

    /**
     * Initializes the controller class.
     */
    @Override
    public void initialize(URL url, ResourceBundle rb) {
        columnaNombreDocumento.setCellValueFactory(celda ->
                new ReadOnlyStringWrapper(celda.getValue().getNombreArchivo()));
        columnaTipoDocumento.setCellValueFactory(celda ->
                new ReadOnlyStringWrapper(celda.getValue().getTipoMime()));
        columnaTamanoDocumento.setCellValueFactory(celda ->
                new ReadOnlyStringWrapper(celda.getValue().getTamanoBytes() + " bytes"));
        tablaDocumentos.setPlaceholder(new Label("El detalle todavía no se ha consultado."));
        tablaDocumentos.getSelectionModel().selectedItemProperty().addListener(
                (observable, anterior, seleccionado) -> actualizarControles());
        for (Button boton : new Button[] {botonVerDocumento, botonAutorizar, botonRechazar}) {
            boton.setVisible(false);
            boton.setManaged(false);
        }
        actualizarControles();
    }

    public void configurar(ConexionServidor conexion, SesionUsuario sesion, Folio folio) {
        configurarConsulta(conexion, sesion, folio, false);
    }

    public void configurarPendiente(ConexionServidor conexion, SesionUsuario sesion, Folio folio) {
        configurarConsulta(conexion, sesion, folio, true);
    }

    private void configurarConsulta(ConexionServidor conexion, SesionUsuario sesion,
            Folio folio, boolean soloPendientes) {
        this.conexion = Objects.requireNonNull(conexion);
        this.sesion = Objects.requireNonNull(sesion);
        this.folio = Objects.requireNonNull(folio);
        String rolPermitido = soloPendientes ? "AUTORIZADOR" : "OPERADOR";
        if (!rolPermitido.equals(sesion.getRol().getCodigoRol())) {
            throw new IllegalArgumentException("La sesión no permite esta consulta de detalle.");
        }
        this.soloPendientes = soloPendientes;
        botonVolver.setText(soloPendientes ? "Volver a pendientes" : "Volver a Mis órdenes");
        borrarDetalle();
        sesionRechazada = sesion.haExpirado();
        estado.setText(sesionRechazada
                ? "La sesión venció. Inicia sesión de nuevo."
                : "Se consultará el detalle de la orden " + folio + ".");
        actualizarControles();
    }

    public void configurarVentana(Stage ventana) {
        ventana.addEventHandler(WindowEvent.WINDOW_SHOWN, evento -> consultarDetalle());
        ventana.addEventFilter(WindowEvent.WINDOW_CLOSE_REQUEST, evento -> {
            if (consultaEnCurso || descargaEnCurso) {
                evento.consume();
            }
        });
        ventana.addEventHandler(WindowEvent.WINDOW_HIDDEN, evento -> {
            ventanaCerrada = true;
            borrarDetalle();
        });
    }

    public boolean requiereIniciarSesion() {
        return sesionRechazada;
    }

    private void consultarDetalle() {
        if (consultaIniciada || ventanaCerrada || !validarSesionActual()) {
            return;
        }
        consultaIniciada = true;
        consultaEnCurso = true;
        estado.setText("Consultando el detalle y comprobando sus documentos...");
        actualizarControles();
        Task<DetalleOrden> consulta = new Task<DetalleOrden>() {
            @Override
            protected DetalleOrden call() throws IOException {
                ServicioConsultaDetalleOrden servicio = new ServicioConsultaDetalleOrden(conexion);
                return soloPendientes ? servicio.consultarPendiente(sesion, folio)
                        : servicio.consultarPropio(sesion, folio);
            }
        };
        consulta.setOnSucceeded(evento -> {
            consultaEnCurso = false;
            if (ventanaCerrada || !validarSesionActual()) {
                return;
            }
            detalle = consulta.getValue();
            ResumenOrden resumen = detalle.getResumen();
            valorFolio.setText(resumen.getFolio().toString());
            valorEstado.setText(resumen.getEstado().name());
            valorSolicitante.setText(soloPendientes ? "Usuario " + resumen.getSolicitanteId()
                    : sesion.getNombreUsuario() + " (" + resumen.getSolicitanteId() + ")");
            valorFecha.setText(FORMATO_FECHA.format(
                    Instant.ofEpochMilli(resumen.getFechaCreacionEpochMs())));
            valorMonto.setText(resumen.getMonto().toString());
            valorBeneficiario.setText(resumen.getBeneficiario().toString());
            valorDescripcion.setText(resumen.getDescripcion().toString());
            tablaDocumentos.getItems().setAll(detalle.getDocumentos().getDocumentos());
            estado.setText("Firma y hashes verificados. Documentos: "
                    + detalle.getDocumentos().getCantidad() + ". Selecciona uno para descargarlo.");
            actualizarControles();
        });
        consulta.setOnFailed(evento -> {
            consultaEnCurso = false;
            if (ventanaCerrada) {
                return;
            }
            borrarDetalle();
            Throwable causa = consulta.getException();
            if (causa instanceof ExcepcionConsultaOrdenes) {
                CodigoError codigo = ((ExcepcionConsultaOrdenes) causa).getCodigoError();
                sesionRechazada = codigo == CodigoError.TOKEN_INVALIDO;
                if (codigo == CodigoError.ORDEN_NO_DISPONIBLE) {
                    estado.setText("La orden ya no está disponible para tu sesión.");
                } else if (codigo == CodigoError.INTEGRIDAD_ORDEN_INVALIDA) {
                    estado.setText("El servidor no pudo verificar la integridad de la orden.");
                } else {
                    estado.setText(causa.getMessage());
                }
            } else if (causa instanceof IllegalStateException) {
                sesionRechazada = true;
                estado.setText("La sesión venció. Inicia sesión de nuevo.");
            } else {
                estado.setText("No se pudo obtener un detalle válido. "
                        + (soloPendientes ? "Vuelve a pendientes" : "Vuelve a Mis órdenes")
                        + " para intentarlo de nuevo.");
            }
            actualizarControles();
        });
        iniciarTarea(consulta, "securevault-detalle-orden");
    }

    @FXML
    private void descargarDocumento() {
        if (consultaEnCurso || descargaEnCurso || ventanaCerrada
                || detalle == null || !validarSesionActual()) {
            return;
        }
        DocumentoRespaldo seleccionado = tablaDocumentos.getSelectionModel().getSelectedItem();
        if (seleccionado == null) {
            return;
        }
        FileChooser selector = new FileChooser();
        selector.setTitle("Guardar documento de respaldo");
        selector.setInitialFileName(seleccionado.getNombreArchivo());
        File destino = selector.showSaveDialog(estado.getScene().getWindow());
        if (destino != null) {
            guardarDocumentoSeleccionado(destino.toPath());
        }
    }

    private void guardarDocumentoSeleccionado(Path destino) {
        if (consultaEnCurso || descargaEnCurso || ventanaCerrada
                || detalle == null || !validarSesionActual()) {
            return;
        }
        DocumentoRespaldo seleccionado = tablaDocumentos.getSelectionModel().getSelectedItem();
        if (seleccionado == null) {
            return;
        }
        descargaEnCurso = true;
        estado.setText("Guardando el documento seleccionado...");
        actualizarControles();
        Task<Void> descarga = new Task<Void>() {
            @Override
            protected Void call() throws IOException {
                new GuardadorDocumentoRespaldo().guardar(seleccionado, destino);
                return null;
            }
        };
        descarga.setOnSucceeded(evento -> {
            descargaEnCurso = false;
            if (ventanaCerrada || !validarSesionActual()) {
                return;
            }
            estado.setText("Documento guardado: " + destino.getFileName());
            actualizarControles();
        });
        descarga.setOnFailed(evento -> {
            descargaEnCurso = false;
            if (ventanaCerrada) {
                return;
            }
            estado.setText(descarga.getException() instanceof FileAlreadyExistsException
                    ? "El archivo ya existe. Selecciona otro nombre para conservar ambos archivos."
                    : "No se pudo guardar el documento. Revisa la carpeta y vuelve a intentarlo.");
            actualizarControles();
        });
        iniciarTarea(descarga, "securevault-descarga-documento");
    }

    private boolean validarSesionActual() {
        if (sesion == null || sesionRechazada || sesion.haExpirado()) {
            sesionRechazada = sesion != null;
            borrarDetalle();
            estado.setText("La sesión venció. Inicia sesión de nuevo.");
            actualizarControles();
            return false;
        }
        return true;
    }

    private void borrarDetalle() {
        detalle = null;
        tablaDocumentos.getItems().clear();
        for (Label etiqueta : new Label[] {valorFolio, valorEstado, valorSolicitante,
                valorFecha, valorMonto, valorBeneficiario, valorDescripcion}) {
            etiqueta.setText("—");
        }
    }

    private void actualizarControles() {
        boolean ocupado = consultaEnCurso || descargaEnCurso;
        boolean bloqueado = ocupado || ventanaCerrada || detalle == null
                || sesionRechazada || sesion == null || sesion.haExpirado();
        botonDescargarDocumento.setDisable(bloqueado
                || tablaDocumentos.getSelectionModel().getSelectedItem() == null);
        tablaDocumentos.setDisable(bloqueado);
        botonVolver.setDisable(ocupado);
    }

    private static void iniciarTarea(Task<?> tarea, String nombre) {
        Thread hilo = new Thread(tarea, nombre);
        hilo.setDaemon(true);
        hilo.start();
    }

    @FXML
    private void volver() {
        if (!consultaEnCurso && !descargaEnCurso) {
            ((Stage) estado.getScene().getWindow()).close();
        }
    }
}
