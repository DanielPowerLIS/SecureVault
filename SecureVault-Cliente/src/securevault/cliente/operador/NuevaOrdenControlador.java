package securevault.cliente.operador;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Objects;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import javafx.stage.WindowEvent;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DocumentoRespaldo;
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
    @FXML private TextField campoDocumento;
    @FXML private PasswordField campoContrasenaFirma;
    @FXML private Label archivoFirmaMostrado;
    @FXML private Label estadoOrden;
    @FXML private Button botonEnviar;
    @FXML private Button botonCerrar;

    private ConexionServidor conexion;
    private SesionUsuario sesion;
    private Path archivoFirma;
    private Path documentoSeleccionado;
    private boolean envioEnCurso;
    private boolean registroSinConfirmar;
    private boolean sesionRechazada;
    private Folio folioRegistrado;

    public void configurar(ConexionServidor conexion,
            SesionUsuario sesion, Path archivoFirma) {
        this.conexion = Objects.requireNonNull(conexion);
        this.sesion = Objects.requireNonNull(sesion);
        this.archivoFirma = Objects.requireNonNull(archivoFirma);
        if (!"OPERADOR".equals(sesion.getRol().getCodigoRol())) {
            throw new IllegalArgumentException("Se requiere una sesión de operador.");
        }
        archivoFirmaMostrado.setText("Archivo de firma: " + archivoFirma.getFileName());
        estadoOrden.setText(sesion.haExpirado()
                ? "La sesión venció. Inicia sesión de nuevo."
                : "Completa los datos y selecciona el documento de respaldo.");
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
    private void seleccionarDocumento() {
        if (!puedeEnviar()) {
            return;
        }
        FileChooser selector = new FileChooser();
        selector.setTitle("Seleccionar documento de respaldo");
        File seleccionado = selector.showOpenDialog(estadoOrden.getScene().getWindow());
        if (seleccionado != null) {
            documentoSeleccionado = seleccionado.toPath();
            campoDocumento.setText(documentoSeleccionado.toString());
        }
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
            if (documentoSeleccionado == null) {
                throw new IllegalArgumentException("Selecciona un documento de respaldo.");
            }
            if (contrasena.length < 12) {
                throw new IllegalArgumentException(
                        "La contraseña del archivo debe tener al menos 12 caracteres.");
            }
        } catch (IllegalArgumentException excepcion) {
            Arrays.fill(contrasena, '\0');
            estadoOrden.setText(excepcion.getMessage());
            return;
        }

        Path documentoParaEnviar = documentoSeleccionado;
        envioEnCurso = true;
        actualizarControles();
        estadoOrden.setText("Leyendo el documento, firmando y enviando la orden...");
        Task<Mensaje> envio = new Task<Mensaje>() {
            @Override
            protected Mensaje call() throws IOException, GeneralSecurityException {
                try {
                    DocumentoRespaldo documento =
                            new LectorDocumentoRespaldo().leer(documentoParaEnviar);
                    return new ServicioRegistroOrden(conexion).registrar(
                            sesion, archivoFirma, contrasena,
                            monto, beneficiario, descripcion, documento);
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
                estadoOrden.setText("Orden registrada. Folio: "
                        + folioRegistrado + ". Estado: PENDIENTE.");
            }
            actualizarControles();
        });
        envio.setOnFailed(evento -> {
            envioEnCurso = false;
            Throwable causa = envio.getException();
            if (causa instanceof ExcepcionRegistroNoConfirmado) {
                registroSinConfirmar = true;
                estadoOrden.setText(causa.getMessage());
            } else if (causa instanceof IllegalArgumentException) {
                estadoOrden.setText(causa.getMessage());
            } else if (causa instanceof IllegalStateException) {
                sesionRechazada = true;
                estadoOrden.setText("La sesión venció. Inicia sesión de nuevo.");
            } else if (causa instanceof IOException
                    || causa instanceof GeneralSecurityException) {
                estadoOrden.setText("No se pudo preparar la orden. Revisa el documento, "
                        + "el archivo de firma y su contraseña.");
            } else {
                estadoOrden.setText("No se pudo preparar la orden.");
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
                estadoOrden.setText("La sesión ya no es válida. Inicia sesión de nuevo.");
                break;
            case LLAVE_PUBLICA_NO_REGISTRADA:
                estadoOrden.setText("Primero prepara y registra tus llaves desde el panel del operador.");
                break;
            case FIRMA_INVALIDA:
                estadoOrden.setText("La firma fue rechazada. Revisa que uses tu archivo de firma original.");
                break;
            case PERMISO_DENEGADO:
                estadoOrden.setText("El servidor no permite registrar esta orden con tu sesión.");
                break;
            default:
                estadoOrden.setText("El servidor rechazó la solicitud. Revisa los datos de la orden.");
                break;
        }
    }

    private boolean puedeEnviar() {
        if (envioEnCurso || folioRegistrado != null || registroSinConfirmar || sesionRechazada) {
            return false;
        }
        if (sesion == null || sesion.haExpirado()) {
            sesionRechazada = true;
            estadoOrden.setText("La sesión venció. Inicia sesión de nuevo.");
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
        botonEnviar.setDisable(bloqueado);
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
