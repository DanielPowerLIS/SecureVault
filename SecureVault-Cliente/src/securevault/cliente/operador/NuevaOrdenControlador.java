package securevault.cliente.operador;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import javafx.concurrent.Task;
import javafx.collections.ListChangeListener;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.ListCell;
import javafx.scene.control.SelectionMode;
import javafx.scene.control.Tooltip;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import javafx.stage.WindowEvent;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.vista.Alertas;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.DocumentosRespaldo;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.Monto;
import securevault.comun.protocolo.CamposOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;

/**
 *
 * @author adair
 */
public final class NuevaOrdenControlador {

    @FXML private VBox formulario;
    @FXML private TextField campoMonto;
    @FXML private TextField campoBeneficiario;
    @FXML private TextArea campoDescripcion;
    @FXML private ListView<Path> listaDocumentos;
    @FXML private Label cantidadDocumentos;
    @FXML private Button botonAgregarDocumentos;
    @FXML private Button botonQuitarDocumentos;
    @FXML private PasswordField campoContrasenaFirma;
    @FXML private Label archivoFirmaMostrado;
    @FXML private Label estadoOrden;
    @FXML private Button botonEnviar;
    @FXML private Button botonCerrar;

    private ConexionServidor conexion;
    private SesionUsuario sesion;
    private Path archivoFirma;
    private boolean envioEnCurso;
    private boolean registroSinConfirmar;
    private boolean sesionRechazada;
    private Folio folioRegistrado;

    @FXML
    private void initialize() {
        listaDocumentos.getSelectionModel().setSelectionMode(SelectionMode.MULTIPLE);
        listaDocumentos.setCellFactory(lista -> new ListCell<Path>() {
            @Override
            protected void updateItem(Path archivo, boolean vacio) {
                super.updateItem(archivo, vacio);
                if (vacio || archivo == null) {
                    setText(null);
                    setTooltip(null);
                } else {
                    setText(archivo.getFileName() == null
                            ? archivo.toString() : archivo.getFileName().toString());
                    setTooltip(new Tooltip(archivo.toString()));
                }
            }
        });
        listaDocumentos.getSelectionModel().getSelectedItems().addListener(
                (ListChangeListener<Path>) cambio -> actualizarControles());
    }

    public void configurar(ConexionServidor conexion,
            SesionUsuario sesion, Path archivoFirma) {
        this.conexion = Objects.requireNonNull(conexion);
        this.sesion = Objects.requireNonNull(sesion);
        this.archivoFirma = Objects.requireNonNull(archivoFirma);
        if (!"OPERADOR".equals(sesion.getRol().getCodigoRol())) {
            throw new IllegalArgumentException("Se requiere una sesión de operador.");
        }
        archivoFirmaMostrado.setText("Archivo de firma: " + archivoFirma.getFileName());
        if (sesion.haExpirado()) {
            Alertas.advertencia(estadoOrden, "La sesión venció. Inicia sesión de nuevo.");
        } else {
            estadoOrden.setText("Completa los datos y agrega entre 1 y 5 documentos de respaldo.");
        }
        actualizarControles();
    }

    public void configurarVentana(Stage ventana) {
        ventana.addEventFilter(WindowEvent.WINDOW_CLOSE_REQUEST, evento -> {
            if (envioEnCurso) {
                evento.consume();
            }
        });
        ventana.addEventHandler(WindowEvent.WINDOW_HIDDEN,
                evento -> campoContrasenaFirma.clear());
    }

    public Folio getFolioRegistrado() {
        return folioRegistrado;
    }

    public boolean hayRegistroSinConfirmar() {
        return registroSinConfirmar;
    }

    public boolean requiereIniciarSesion() {
        return sesionRechazada;
    }

    @FXML
    private void agregarDocumentos() {
        if (!puedeEnviar()) {
            return;
        }
        FileChooser selector = new FileChooser();
        selector.setTitle("Agregar documentos de respaldo");
        List<File> seleccionados = selector.showOpenMultipleDialog(estadoOrden.getScene().getWindow());
        if (seleccionados != null) {
            List<Path> rutas = new ArrayList<>();
            for (File archivo : seleccionados) {
                rutas.add(archivo.toPath());
            }
            agregarRutas(rutas);
        }
    }

    private void agregarRutas(List<Path> rutas) {
        if (!puedeEnviar()) {
            return;
        }
        List<Path> seleccionCompleta = new ArrayList<>(listaDocumentos.getItems());
        for (Path ruta : rutas) {
            Path normalizada = ruta.toAbsolutePath().normalize();
            if (!seleccionCompleta.contains(normalizada)) {
                seleccionCompleta.add(normalizada);
            }
            if (seleccionCompleta.size() > DocumentosRespaldo.CANTIDAD_MAXIMA) {
                Alertas.advertencia(estadoOrden, "Solo puedes agregar hasta 5 documentos. Selecciona menos archivos.");
                return;
            }
        }
        listaDocumentos.getItems().setAll(seleccionCompleta);
        estadoOrden.setText("Documentos seleccionados: " + seleccionCompleta.size());
        actualizarControles();
    }

    @FXML
    private void quitarDocumentos() {
        if (!puedeEnviar()) {
            return;
        }
        List<Path> seleccionados = new ArrayList<>(
                listaDocumentos.getSelectionModel().getSelectedItems());
        listaDocumentos.getItems().removeAll(seleccionados);
        estadoOrden.setText("Documentos seleccionados: " + listaDocumentos.getItems().size());
        actualizarControles();
    }

    @FXML
    private void enviarOrden() {
        if (!puedeEnviar()) {
            campoContrasenaFirma.clear();
            return;
        }
        char[] contrasena = campoContrasenaFirma.getText().toCharArray();
        campoContrasenaFirma.clear();
        final Monto monto;
        final Beneficiario beneficiario;
        final Descripcion descripcion;
        try {
            monto = new Monto(campoMonto.getText());
            beneficiario = new Beneficiario(campoBeneficiario.getText());
            descripcion = new Descripcion(campoDescripcion.getText());
            if (listaDocumentos.getItems().isEmpty()
                    || listaDocumentos.getItems().size() > DocumentosRespaldo.CANTIDAD_MAXIMA) {
                throw new IllegalArgumentException("Agrega entre 1 y 5 documentos de respaldo.");
            }
            if (contrasena.length < 12) {
                throw new IllegalArgumentException(
                        "La contraseña del archivo debe tener al menos 12 caracteres.");
            }
        } catch (IllegalArgumentException excepcion) {
            Arrays.fill(contrasena, '\0');
            Alertas.advertencia(estadoOrden, excepcion.getMessage());
            return;
        }

        List<Path> documentosParaEnviar = new ArrayList<>(listaDocumentos.getItems());
        envioEnCurso = true;
        actualizarControles();
        estadoOrden.setText("Leyendo los documentos, firmando y enviando la orden...");
        Task<Mensaje> envio = new Task<Mensaje>() {
            @Override
            protected Mensaje call() throws IOException, GeneralSecurityException {
                try {
                    List<DocumentoRespaldo> documentosLeidos = new ArrayList<>();
                    LectorDocumentoRespaldo lector = new LectorDocumentoRespaldo();
                    for (Path ruta : documentosParaEnviar) {
                        documentosLeidos.add(lector.leer(ruta));
                    }
                    DocumentosRespaldo documentos = new DocumentosRespaldo(documentosLeidos);
                    return new ServicioRegistroOrden(conexion).registrarConDocumentos(
                            sesion, archivoFirma, contrasena,
                            monto, beneficiario, descripcion, documentos);
                } finally {
                    Arrays.fill(contrasena, '\0');
                }
            }
        };
        envio.setOnSucceeded(evento -> {
            envioEnCurso = false;
            Mensaje respuesta = envio.getValue();
            if (respuesta.esError()) {
                mostrarRechazo(respuesta.getCodigoError());
            } else {
                folioRegistrado = new Folio(Long.parseLong(
                        respuesta.getCampo(CamposOrden.CAMPO_ORDEN_ID)));
                Alertas.informacion(estadoOrden, "Orden registrada. Folio: "
                        + folioRegistrado + ". Estado: PENDIENTE.");
            }
            actualizarControles();
        });
        envio.setOnFailed(evento -> {
            envioEnCurso = false;
            Throwable causa = envio.getException();
            if (causa instanceof ExcepcionRegistroNoConfirmado) {
                registroSinConfirmar = true;
                Alertas.advertencia(estadoOrden, causa.getMessage());
            } else if (causa instanceof IllegalArgumentException) {
                Alertas.advertencia(estadoOrden, causa.getMessage());
            } else if (causa instanceof IllegalStateException) {
                sesionRechazada = true;
                Alertas.advertencia(estadoOrden, "La sesión venció. Inicia sesión de nuevo.");
            } else if (causa instanceof IOException
                    || causa instanceof GeneralSecurityException) {
                Alertas.error(estadoOrden, "No se pudo preparar la orden. Revisa los documentos, "
                        + "el archivo de firma y su contraseña.");
            } else {
                Alertas.error(estadoOrden, "No se pudo preparar la orden.");
            }
            actualizarControles();
        });
        Thread hilo = new Thread(envio, "securevault-registro-orden");
        hilo.setDaemon(true);
        hilo.start();
    }

    private void mostrarRechazo(CodigoError codigo) {
        switch (codigo) {
            case TOKEN_INVALIDO:
                sesionRechazada = true;
                Alertas.advertencia(estadoOrden, "La sesión ya no es válida. Inicia sesión de nuevo.");
                break;
            case LLAVE_PUBLICA_NO_REGISTRADA:
                Alertas.advertencia(estadoOrden, "Primero prepara y registra tus llaves desde el panel del operador.");
                break;
            case FIRMA_INVALIDA:
                Alertas.error(estadoOrden, "La firma fue rechazada. Revisa que uses tu archivo de firma original.");
                break;
            case PERMISO_DENEGADO:
                Alertas.error(estadoOrden, "El servidor no permite registrar esta orden con tu sesión.");
                break;
            default:
                Alertas.advertencia(estadoOrden, "El servidor rechazó la solicitud. Revisa los datos de la orden.");
                break;
        }
    }

    private boolean puedeEnviar() {
        if (envioEnCurso || folioRegistrado != null || registroSinConfirmar || sesionRechazada) {
            return false;
        }
        if (sesion == null || sesion.haExpirado()) {
            sesionRechazada = true;
            Alertas.advertencia(estadoOrden, "La sesión venció. Inicia sesión de nuevo.");
            actualizarControles();
            return false;
        }
        return true;
    }

    private void actualizarControles() {
        boolean bloqueado = envioEnCurso || folioRegistrado != null
                || registroSinConfirmar || sesionRechazada
                || sesion == null || sesion.haExpirado();
        formulario.setDisable(bloqueado);
        int cantidad = listaDocumentos.getItems().size();
        cantidadDocumentos.setText("Documentos: " + cantidad + " de " + DocumentosRespaldo.CANTIDAD_MAXIMA);
        botonAgregarDocumentos.setDisable(bloqueado || cantidad >= DocumentosRespaldo.CANTIDAD_MAXIMA);
        botonQuitarDocumentos.setDisable(bloqueado
                || listaDocumentos.getSelectionModel().getSelectedItems().isEmpty());
        botonEnviar.setDisable(bloqueado || cantidad == 0);
        botonCerrar.setDisable(envioEnCurso);
    }

    @FXML
    private void cerrarFormulario() {
        if (!envioEnCurso) {
            campoContrasenaFirma.clear();
            ((Stage) estadoOrden.getScene().getWindow()).close();
        }
    }
}
