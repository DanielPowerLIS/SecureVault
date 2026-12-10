package securevault.cliente.operador;

import java.io.IOException;
import java.io.File;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.security.PublicKey;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Collections;
import java.util.Objects;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import javafx.stage.Modality;
import securevault.comun.dominio.Folio;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.vista.Alertas;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.cliente.seguridad.PreparadorLlavesUsuario;
import securevault.cliente.seguridad.ServicioRegistroLlavePublica;
import securevault.cliente.vista.controlador.LoginControlador;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;

/**
 *
 * @author adair
 */
public final class OperadorControlador {

    private static final DateTimeFormatter FORMATO_FECHA =
            DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")
                    .withZone(ZoneId.systemDefault());

    @FXML
    private Label nombreUsuario;

    @FXML
    private Label rolUsuario;

    @FXML
    private Label vencimientoSesion;

    @FXML
    private Label estado;

    @FXML
    private Button botonCerrarSesion;

    @FXML
    private VBox panelLlaves;

    @FXML
    private TextField rutaArchivoFirma;

    @FXML
    private PasswordField contrasenaArchivoFirma;

    @FXML
    private PasswordField confirmacionContrasena;

    @FXML
    private Label etiquetaConfirmacion;

    @FXML
    private Label estadoLlaves;

    @FXML
    private Button botonPrepararLlaves;

    @FXML
    private Button botonNuevaOrden;

    @FXML
    private Button botonMisOrdenes;

    private boolean registroSinConfirmar;
    private Path archivoFirmaSeleccionado;
    private boolean crearArchivo;
    private boolean preparacionEnCurso;
    private boolean llavesPreparadas;
    private ConexionServidor conexion;
    private PublicKey llavePublicaServidor;
    private SesionUsuario sesion;
    private boolean cierreEnCurso;

    public void configurar(
            ConexionServidor conexion,
            PublicKey llavePublicaServidor,
            SesionUsuario sesion) {
        Objects.requireNonNull(conexion, "La conexión es obligatoria.");
        Objects.requireNonNull(llavePublicaServidor,
                "La llave pública del servidor es obligatoria.");
        Objects.requireNonNull(sesion, "La sesión es obligatoria.");
        if (!"OPERADOR".equals(sesion.getRol().getCodigoRol())) {
            throw new IllegalArgumentException(
                    "La pantalla requiere una sesión de operador.");
        }

        this.conexion = conexion;
        this.llavePublicaServidor = llavePublicaServidor;
        this.sesion = sesion;
        nombreUsuario.setText(sesion.getNombreUsuario());
        rolUsuario.setText(sesion.getRol().getCodigoRol());
        vencimientoSesion.setText(FORMATO_FECHA.format(
                Instant.ofEpochMilli(sesion.getFechaExpiracionEpochMs())));
        if (sesion.haExpirado()) {
            Alertas.advertencia(estado, "La sesión venció. Cierra sesión e ingresa de nuevo.");
        } else {
            Alertas.informacion(estado, "Sesión iniciada correctamente.");
        }
        actualizarControlesLlaves();
    }

    @FXML
    private void abrirMisOrdenes() {
        if (!sesionDisponible()) {
            return;
        }
        limpiarContrasenas();
        try {
            FXMLLoader cargador = new FXMLLoader(OperadorControlador.class.getResource(
                    "/securevault/cliente/operador/PantallaConsultaOrdenes.fxml"));
            Parent vista = cargador.load();
            ConsultaOrdenesControlador controlador = cargador.getController();
            controlador.configurar(conexion, sesion);

            Stage ventana = new Stage();
            ventana.initOwner(estado.getScene().getWindow());
            ventana.initModality(Modality.WINDOW_MODAL);
            ventana.setTitle("SecureVault - Mis órdenes");
            ventana.setScene(new Scene(vista));
            controlador.configurarVentana(ventana);
            ventana.showAndWait();

            if (controlador.requiereIniciarSesion()) {
                sesion = null;
                llavesPreparadas = false;
                estado.setText("");
            }
        } catch (IOException | IllegalArgumentException excepcion) {
            Alertas.error(estado, "No se pudo abrir la consulta de órdenes.");
        } finally {
            actualizarControlesLlaves();
        }
    }

    @FXML
    private void abrirNuevaOrden() {
        if (!sesionDisponible()) {
            return;
        }
        if (!llavesPreparadas || archivoFirmaSeleccionado == null) {
            Alertas.advertencia(estado, "Prepara tus llaves antes de crear una orden.");
            return;
        }
        if (registroSinConfirmar) {
            Alertas.advertencia(estado, "Verifica tus órdenes antes de realizar otro envío.");
            return;
        }
        limpiarContrasenas();
        try {
            FXMLLoader cargador = new FXMLLoader(OperadorControlador.class.getResource(
                    "/securevault/cliente/operador/PantallaNuevaOrden.fxml"));
            Parent vista = cargador.load();
            NuevaOrdenControlador controlador = cargador.getController();
            controlador.configurar(conexion, sesion, archivoFirmaSeleccionado);

            Stage ventana = new Stage();
            ventana.initOwner(estado.getScene().getWindow());
            ventana.initModality(Modality.WINDOW_MODAL);
            ventana.setTitle("SecureVault - Nueva orden");
            ventana.setScene(new Scene(vista));
            controlador.configurarVentana(ventana);
            ventana.showAndWait();

            if (controlador.hayRegistroSinConfirmar()) {
                registroSinConfirmar = true;
                estado.setText("");
            } else if (controlador.requiereIniciarSesion()) {
                sesion = null;
                llavesPreparadas = false;
                estado.setText("");
            } else {
                Folio folio = controlador.getFolioRegistrado();
                if (folio != null) {
                    estado.setText("");
                }
            }
        } catch (IOException | IllegalArgumentException excepcion) {
            Alertas.error(estado, "No se pudo abrir el formulario de la orden.");
        } finally {
            actualizarControlesLlaves();
        }
    }

    @FXML
    private void seleccionarArchivoFirma() {
        if (!sesionDisponible()) {
            return;
        }
        limpiarContrasenas();
        FileChooser selector = crearSelectorArchivo();
        selector.setTitle("Seleccionar archivo de firma");
        File seleccionado = selector.showOpenDialog(estado.getScene().getWindow());
        if (seleccionado != null) {
            seleccionarRutaFirma(seleccionado.toPath(), false);
        }
    }

    @FXML
    private void crearArchivoFirma() {
        if (!sesionDisponible()) {
            return;
        }
        limpiarContrasenas();
        FileChooser selector = crearSelectorArchivo();
        selector.setTitle("Crear archivo de firma");
        selector.setInitialFileName("firma-usuario-"
                + sesion.getUsuarioId().getIdentificadorUsuario() + ".p12");
        File seleccionado = selector.showSaveDialog(estado.getScene().getWindow());
        if (seleccionado != null) {
            String nombreArchivo = seleccionado.getName()
                    .toLowerCase(java.util.Locale.ROOT);
            if (!nombreArchivo.endsWith(".p12") && !nombreArchivo.endsWith(".pfx")) {
                seleccionado = new File(seleccionado.getParentFile(),
                        seleccionado.getName() + ".p12");
            }
            seleccionarRutaFirma(seleccionado.toPath(), true);
        }
    }

    private FileChooser crearSelectorArchivo() {
        FileChooser selector = new FileChooser();
        selector.getExtensionFilters().add(new FileChooser.ExtensionFilter(
                "Archivo de firma PKCS12 (*.p12, *.pfx)", "*.p12", "*.pfx"));
        File documentos = new File(System.getProperty("user.home"), "Documents");
        if (documentos.isDirectory()) {
            selector.setInitialDirectory(documentos);
        }
        return selector;
    }

    private void seleccionarRutaFirma(Path ruta, boolean crearNuevo) {
        limpiarContrasenas();
        archivoFirmaSeleccionado = ruta.toAbsolutePath().normalize();
        rutaArchivoFirma.setText(archivoFirmaSeleccionado.toString());
        crearArchivo = crearNuevo;
        llavesPreparadas = false;
        mostrarConfirmacion(crearNuevo);
        estadoLlaves.setText(crearNuevo
                ? "Elige una contraseña de al menos 12 caracteres y confírmala."
                : "Ingresa la contraseña del archivo seleccionado.");
        actualizarControlesLlaves();
    }

    @FXML
    private void prepararLlavesFirma() {
        if (!sesionDisponible() || archivoFirmaSeleccionado == null) {
            return;
        }
        char[] contrasena = contrasenaArchivoFirma.getText().toCharArray();
        char[] confirmacion = confirmacionContrasena.getText().toCharArray();
        limpiarContrasenas();
        try {
            if (contrasena.length < 12) {
                Arrays.fill(contrasena, '\0');
                Alertas.advertencia(estadoLlaves, "La contraseña debe tener al menos 12 caracteres.");
                return;
            }
            if (crearArchivo && !Arrays.equals(contrasena, confirmacion)) {
                Arrays.fill(contrasena, '\0');
                Alertas.advertencia(estadoLlaves, "Las contraseñas no coinciden. Escríbelas de nuevo.");
                return;
            }
        } finally {
            Arrays.fill(confirmacion, '\0');
        }

        Path rutaSeleccionada = archivoFirmaSeleccionado;
        SesionUsuario sesionActual = sesion;
        boolean crearNuevo = crearArchivo;
        preparacionEnCurso = true;
        llavesPreparadas = false;
        actualizarControlesLlaves();
        estadoLlaves.setText(crearNuevo
                ? "Creando el archivo de firma..." : "Abriendo el archivo de firma...");

        Task<PublicKey> preparacion = new Task<PublicKey>() {
            @Override
            protected PublicKey call() throws IOException, GeneralSecurityException {
                PreparadorLlavesUsuario preparador = new PreparadorLlavesUsuario();
                return crearNuevo
                        ? preparador.crearArchivo(rutaSeleccionada,
                                sesionActual.getNombreUsuario(), contrasena)
                        : preparador.recuperarPublica(rutaSeleccionada, contrasena);
            }
        };
        preparacion.setOnSucceeded(evento -> {
            crearArchivo = false;
            mostrarConfirmacion(false);
            if (sesionActual.haExpirado()) {
                terminarPreparacion("El archivo está listo, pero la sesión venció. "
                        + "Ingresa de nuevo y selecciona este mismo archivo.", false);
                return;
            }
            registrarPublicaFirma(sesionActual, preparacion.getValue());
        });
        preparacion.setOnFailed(evento -> {
            String mensaje;
            if (preparacion.getException() instanceof FileAlreadyExistsException) {
                mensaje = "Ese archivo ya existe. Usa Seleccionar archivo para abrirlo.";
            } else {
                mensaje = crearNuevo
                        ? "No se pudo crear el archivo. Revisa la ubicación y los permisos."
                        : "No se pudo abrir el archivo. Revisa la contraseña y el archivo seleccionado.";
            }
            terminarPreparacion(mensaje, false);
        });
        ejecutarTareaLlaves(preparacion);
    }

    private void registrarPublicaFirma(SesionUsuario sesionActual, PublicKey publica) {
        estadoLlaves.setText("Confirmando la llave pública con el servidor...");
        Task<Mensaje> registro = new Task<Mensaje>() {
            @Override
            protected Mensaje call() throws IOException {
                Mensaje respuesta = new ServicioRegistroLlavePublica(conexion).registrar(
                        sesionActual.getTokenSesion(), publica);
                if (respuesta.esError()) {
                    respuesta.getCodigoError();
                }
                return respuesta;
            }
        };
        registro.setOnSucceeded(evento -> {
            Mensaje respuesta = registro.getValue();
            if (!respuesta.esError()) {
                terminarPreparacion("Llaves listas para firmar. "
                        + "La llave pública fue confirmada por el servidor.", true);
                return;
            }
            CodigoError codigo = respuesta.getCodigoError();
            if (codigo == CodigoError.TOKEN_INVALIDO) {
                sesion = null;
                terminarPreparacion("La sesión ya no es válida. Ingresa de nuevo "
                        + "y selecciona este mismo archivo.", false);
            } else if (codigo == CodigoError.PERMISO_DENEGADO) {
                terminarPreparacion("El servidor rechazó esta llave. Si ya registraste "
                        + "otra, selecciona su archivo original.", false);
            } else {
                terminarPreparacion("El archivo está listo, pero el servidor no confirmó "
                        + "el registro. Vuelve a intentar con este mismo archivo.", false);
            }
        });
        registro.setOnFailed(evento -> terminarPreparacion(
                "El archivo está listo, pero no se pudo confirmar la llave pública. "
                        + "Revisa la conexión y vuelve a intentar con este mismo archivo.", false));
        ejecutarTareaLlaves(registro);
    }

    private void ejecutarTareaLlaves(Task<?> tarea) {
        Thread hilo = new Thread(tarea, "securevault-llaves-operador");
        hilo.setDaemon(true);
        hilo.start();
    }

    private void terminarPreparacion(String mensaje, boolean preparadas) {
        preparacionEnCurso = false;
        llavesPreparadas = preparadas;
        Alertas.mostrar(estadoLlaves, preparadas ? javafx.scene.control.Alert.AlertType.INFORMATION
                : javafx.scene.control.Alert.AlertType.ERROR, mensaje);
        actualizarControlesLlaves();
    }

    private boolean sesionDisponible() {
        if (preparacionEnCurso || cierreEnCurso) {
            return false;
        }
        if (sesion == null || sesion.haExpirado()) {
            limpiarContrasenas();
            Alertas.advertencia(estadoLlaves, "La sesión venció. Cierra sesión e ingresa de nuevo.");
            actualizarControlesLlaves();
            return false;
        }
        return true;
    }

    private void limpiarContrasenas() {
        contrasenaArchivoFirma.clear();
        confirmacionContrasena.clear();
    }

    private void mostrarConfirmacion(boolean mostrar) {
        etiquetaConfirmacion.setVisible(mostrar);
        etiquetaConfirmacion.setManaged(mostrar);
        confirmacionContrasena.setVisible(mostrar);
        confirmacionContrasena.setManaged(mostrar);
    }

    private void actualizarControlesLlaves() {
        panelLlaves.setDisable(preparacionEnCurso || cierreEnCurso
                || sesion == null || sesion.haExpirado());
        botonPrepararLlaves.setDisable(archivoFirmaSeleccionado == null);
        botonCerrarSesion.setDisable(preparacionEnCurso || cierreEnCurso);
        botonMisOrdenes.setDisable(preparacionEnCurso || cierreEnCurso
                || sesion == null || sesion.haExpirado());
        botonNuevaOrden.setDisable(!llavesPreparadas || archivoFirmaSeleccionado == null
                || registroSinConfirmar || preparacionEnCurso || cierreEnCurso
                || sesion == null || sesion.haExpirado());
    }

    @FXML
    private void cerrarSesion() {
        if (cierreEnCurso || preparacionEnCurso
                || conexion == null || llavePublicaServidor == null) {
            return;
        }
        if (sesion == null) {
            regresarAlLogin("Sesión cerrada en este equipo.");
            return;
        }

        Mensaje peticion = new Mensaje(TipoMensaje.CERRAR_SESION,
                Collections.singletonMap(
                        Mensaje.CAMPO_TOKEN, sesion.getTokenSesion()));
        sesion = null;
        limpiarContrasenas();
        archivoFirmaSeleccionado = null;
        rutaArchivoFirma.clear();
        llavesPreparadas = false;
        panelLlaves.setDisable(true);
        nombreUsuario.setText("");
        rolUsuario.setText("");
        vencimientoSesion.setText("");
        cierreEnCurso = true;
        botonCerrarSesion.setDisable(true);
        estado.setText("Cerrando sesión...");
        actualizarControlesLlaves();

        Task<String> cierre = new Task<String>() {
            @Override
            protected String call() throws IOException {
                Mensaje respuesta = conexion.enviar(peticion);
                if (respuesta != null
                        && (respuesta.getTipo() == TipoMensaje.RESPUESTA_EXITOSA
                        || (respuesta.esError()
                        && respuesta.getCodigoError() == CodigoError.TOKEN_INVALIDO))) {
                    return "Sesión cerrada.";
                }
                return "La sesión se cerró en este equipo, "
                        + "pero el servidor no confirmó la revocación.";
            }
        };
        cierre.setOnSucceeded(evento -> regresarAlLogin(cierre.getValue()));
        cierre.setOnFailed(evento -> regresarAlLogin(
                "La sesión se cerró en este equipo, "
                        + "pero no se pudo avisar al servidor."));

        Thread hiloCierre = new Thread(cierre, "securevault-cierre-operador");
        hiloCierre.setDaemon(true);
        hiloCierre.start();
    }

    private void regresarAlLogin(String mensaje) {
        try {
            FXMLLoader cargador = new FXMLLoader(
                    OperadorControlador.class.getResource(
                            "/securevault/cliente/vista/fxml/PantallaLogin.fxml"));
            Parent vista = cargador.load();
            LoginControlador controlador = cargador.getController();
            controlador.configurar(conexion, llavePublicaServidor);
            if ("Sesión cerrada.".equals(mensaje)) {
                controlador.mostrarEstado(mensaje);
            } else {
                controlador.mostrarAdvertencia(mensaje);
            }

            Stage ventana = (Stage) estado.getScene().getWindow();
            ventana.setScene(new Scene(vista));
            ventana.setTitle("SecureVault - Inicio de sesión");
        } catch (IOException excepcion) {
            Alertas.error(estado, mensaje + " No se pudo abrir el inicio de sesión. "
                    + "Pulsa Cerrar sesión para intentarlo de nuevo.");
        } finally {
            cierreEnCurso = false;
            botonCerrarSesion.setDisable(false);
        }
    }
}
