package securevault.cliente.autorizador;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Collections;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Level;
import java.util.logging.Logger;
import javafx.animation.PauseTransition;
import javafx.concurrent.Task;
import javafx.event.ActionEvent;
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
import javafx.util.Duration;
import securevault.cliente.autorizador.ServicioDecisionOrden.DecisionPendiente;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.vista.Alertas;
import securevault.cliente.seguridad.PreparadorLlavesUsuario;
import securevault.cliente.seguridad.ServicioRegistroLlavePublica;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.cliente.seguridad.VerificadorDetalleOrden;
import securevault.comun.dominio.DecisionOrden;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.EstadoOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;

/**
 *
 * @author adair
 */
public final class DecisionOrdenControlador {

    private static final Logger REGISTRO = Logger.getLogger(DecisionOrdenControlador.class.getName());
    private static final String MENSAJE_FALLA_DECISION = "No se pudo completar la decisión de la orden.";
    private static final String PREFIJO_CAUSA = " Causa: ";
    private static final String SEPARADOR_CAUSA = ": ";
    private static final String CAUSA_DESCONOCIDA = "desconocida";
    private static final DateTimeFormatter FORMATO_FECHA = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    @FXML private Label titulo;
    @FXML private Label resumen;
    @FXML private VBox panelFirma;
    @FXML private TextField rutaArchivo;
    @FXML private PasswordField contrasena;
    @FXML private PasswordField confirmacionContrasena;
    @FXML private Label etiquetaConfirmacion;
    @FXML private Label etiquetaMotivo;
    @FXML private TextArea motivo;
    @FXML private Button botonSeleccionar;
    @FXML private Button botonCrear;
    @FXML private Button botonSolicitar;
    @FXML private VBox panelMfa;
    @FXML private Label codigoVisible;
    @FXML private Label vencimiento;
    @FXML private Label decisionFirmada;
    @FXML private Button botonConfirmar;
    @FXML private Button botonNuevoCodigo;
    @FXML private Button botonVolver;
    @FXML private Label estado;

    private final char[] codigo = new char[6];
    private final PauseTransition caducidad = new PauseTransition();
    private int digitos;
    private int intentos;
    private ConexionServidor conexion;
    private ServicioDecisionOrden servicio;
    private SesionUsuario sesion;
    private DetalleOrden detalle;
    private EstadoOrden estadoDeseado;
    private EstadoOrden estadoConfirmado;
    private DecisionPendiente pendiente;
    private Path archivo;
    private boolean crearArchivo;
    private boolean operacionEnCurso;
    private boolean sesionRechazada;
    private boolean ordenNoDisponible;
    private boolean resultadoSinConfirmar;
    private boolean actualizarPendientes;
    private boolean ventanaCerrada;

    @FXML
    private void initialize() {
        mostrarConfirmacion(false);
        limpiarCodigo();
        actualizarControles();
    }

    public void configurar(ConexionServidor conexion, PublicKey publicaServidor, SesionUsuario sesion,
            DetalleOrden detalle, EstadoOrden estadoDeseado) {
        Objects.requireNonNull(sesion);
        Objects.requireNonNull(detalle);
        if (!"AUTORIZADOR".equals(sesion.getRol().getCodigoRol())
                || detalle.getResumen().getSolicitanteId().getIdentificadorUsuario()
                == sesion.getUsuarioId().getIdentificadorUsuario()) {
            throw new IllegalArgumentException("La sesión no permite decidir sobre esta orden.");
        }
        if (detalle.getResumen().getEstado() != EstadoOrden.PENDIENTE
                || (estadoDeseado != EstadoOrden.AUTORIZADA && estadoDeseado != EstadoOrden.RECHAZADA)) {
            throw new IllegalArgumentException("La orden o la decisión no están disponibles.");
        }
        this.conexion = Objects.requireNonNull(conexion);
        this.servicio = new ServicioDecisionOrden(conexion, publicaServidor);
        this.sesion = sesion;
        this.detalle = detalle;
        this.estadoDeseado = estadoDeseado;
        titulo.setText(estadoDeseado == EstadoOrden.AUTORIZADA ? "Autorizar orden" : "Rechazar orden");
        resumen.setText("Folio " + detalle.getResumen().getFolio() + " · Solicitante "
                + detalle.getResumen().getSolicitanteId() + " · Monto " + detalle.getResumen().getMonto());
        etiquetaMotivo.setText(estadoDeseado == EstadoOrden.RECHAZADA ? "Motivo del rechazo (obligatorio)" : "Motivo (opcional)");
        botonSolicitar.setText("Firmar y solicitar código");
        botonConfirmar.setText(estadoDeseado == EstadoOrden.AUTORIZADA ? "Confirmar autorización" : "Confirmar rechazo");
        estado.setText("Selecciona tu archivo de firma o crea uno si todavía no tienes. El motivo admite hasta 500 caracteres.");
        programarCaducidad();
        actualizarControles();
    }

    public void configurarVentana(Stage ventana) {
        ventana.addEventFilter(WindowEvent.WINDOW_CLOSE_REQUEST, evento -> {
            if (operacionEnCurso) {
                evento.consume();
            }
        });
        ventana.addEventHandler(WindowEvent.WINDOW_HIDDEN, evento -> {
            ventanaCerrada = true;
            caducidad.stop();
            limpiarSecretos();
            if (!operacionEnCurso) {
                descartarPendiente();
            }
        });
    }

    public EstadoOrden getEstadoConfirmado() { return estadoConfirmado; }
    public boolean requiereIniciarSesion() { return sesionRechazada; }
    public boolean hayResultadoSinConfirmar() { return resultadoSinConfirmar; }
    public boolean debeActualizarPendientes() { return actualizarPendientes; }

    @FXML
    private void seleccionarArchivo() {
        if (!puedePreparar()) { return; }
        FileChooser selector = crearSelector();
        selector.setTitle("Seleccionar archivo de firma");
        File seleccionado = selector.showOpenDialog(estado.getScene().getWindow());
        if (seleccionado != null) { seleccionarRuta(seleccionado.toPath(), false); }
    }

    @FXML
    private void crearArchivo() {
        if (!puedePreparar()) { return; }
        FileChooser selector = crearSelector();
        selector.setTitle("Crear archivo de firma");
        selector.setInitialFileName("firma-" + sesion.getUsuarioId() + ".p12");
        File seleccionado = selector.showSaveDialog(estado.getScene().getWindow());
        if (seleccionado != null) { seleccionarRuta(seleccionado.toPath(), true); }
    }

    private FileChooser crearSelector() {
        FileChooser selector = new FileChooser();
        selector.getExtensionFilters().add(new FileChooser.ExtensionFilter("Archivo de firma PKCS12", "*.p12", "*.pfx"));
        return selector;
    }

    private void seleccionarRuta(Path ruta, boolean crear) {
        if (!puedePreparar()) { return; }
        archivo = Objects.requireNonNull(ruta).toAbsolutePath().normalize();
        crearArchivo = crear;
        limpiarSecretos();
        rutaArchivo.setText(archivo.toString());
        mostrarConfirmacion(crear);
        estado.setText(crear ? "Se creará un archivo nuevo. No se sustituirá un archivo existente."
                : "Introduce la contraseña de tu archivo de firma.");
        actualizarControles();
    }

    @FXML
    private void solicitarCodigo() {
        if (!puedePreparar()) { return; }
        char[] clave = contrasena.getText().toCharArray();
        char[] confirmacion = confirmacionContrasena.getText().toCharArray();
        contrasena.clear(); confirmacionContrasena.clear();
        boolean entregada = false;
        try {
            if (archivo == null || clave.length < 12) {
                Alertas.advertencia(estado, "Selecciona un archivo y escribe una contraseña de al menos 12 caracteres.");
                return;
            }
            if (crearArchivo && !Arrays.equals(clave, confirmacion)) {
                Alertas.advertencia(estado, "Las contraseñas del archivo nuevo no coinciden.");
                return;
            }
            DecisionOrden decision = new DecisionOrden(estadoDeseado, motivo.getText());
            Path ruta = archivo;
            boolean crear = crearArchivo;
            AtomicBoolean creado = new AtomicBoolean();
            operacionEnCurso = true;
            estado.setText("Verificando la firma, preparando el archivo y solicitando el código...");
            actualizarControles();
            Task<DecisionPendiente> tarea = new Task<DecisionPendiente>() {
                @Override
                protected DecisionPendiente call() throws IOException, GeneralSecurityException {
                    char[] copia = clave.clone();
                    try {
                        validarSesionTrabajo();
                        if (!new VerificadorDetalleOrden().verificar(detalle)) {
                            throw new GeneralSecurityException("La firma del solicitante no es válida.");
                        }
                        PreparadorLlavesUsuario preparador = new PreparadorLlavesUsuario();
                        PublicKey publica = crear ? preparador.crearArchivo(ruta, sesion.getNombreUsuario(), copia)
                                : preparador.recuperarPublica(ruta, copia);
                        creado.set(crear);
                        validarSesionTrabajo();
                        Mensaje registro = new ServicioRegistroLlavePublica(conexion).registrar(sesion.getTokenSesion(), publica);
                        validarRegistro(registro);
                        return servicio.solicitarCodigo(sesion, detalle, decision, ruta, clave);
                    } finally {
                        Arrays.fill(copia, '\0'); Arrays.fill(clave, '\0');
                    }
                }
            };
            tarea.setOnSucceeded(evento -> {
                operacionEnCurso = false;
                ajustarArchivoCreado(creado.get());
                pendiente = tarea.getValue();
                if (ventanaCerrada || !sesionDisponible()) {
                    descartarPendiente();
                    return;
                }
                intentos = 0;
                limpiarCodigo();
                vencimiento.setText("Código válido hasta " + FORMATO_FECHA.format(Instant.ofEpochMilli(pendiente.getExpiraEnMs())));
                String motivoFirmado = pendiente.getDecision().getMotivoDecision();
                decisionFirmada.setText("Decisión firmada: " + pendiente.getDecision().getEstadoFinal().name()
                        + (motivoFirmado.isEmpty() ? ". Motivo no indicado." : ". Motivo: " + motivoFirmado));
                Alertas.informacion(estado, "Código enviado. Ingresa los seis dígitos con el teclado de la pantalla para confirmar esta decisión.");
                programarCaducidad();
                actualizarControles();
            });
            tarea.setOnFailed(evento -> {
                operacionEnCurso = false;
                ajustarArchivoCreado(creado.get());
                if (!ventanaCerrada) { tratarError(tarea.getException(), false); }
            });
            iniciarTarea(tarea, "securevault-preparar-decision");
            entregada = true;
        } catch (IllegalArgumentException excepcion) {
            Alertas.advertencia(estado, "El motivo es obligatorio al rechazar y no puede superar 500 caracteres.");
        } finally {
            Arrays.fill(confirmacion, '\0');
            if (!entregada) { Arrays.fill(clave, '\0'); }
        }
    }

    private static void validarRegistro(Mensaje respuesta) throws IOException {
        if (respuesta.esError()) {
            if (!respuesta.getCampos().keySet().equals(Collections.singleton(Mensaje.CAMPO_CODIGO_ERROR))) {
                throw new IOException("La respuesta al registro de la pública no es válida.");
            }
            try { throw new ExcepcionDecisionOrden(respuesta.getCodigoError()); }
            catch (IllegalArgumentException excepcion) { throw new IOException("El código de error no es válido.", excepcion); }
        }
        if (respuesta.getTipo() != TipoMensaje.RESPUESTA_EXITOSA || !respuesta.getCampos().isEmpty()) {
            throw new IOException("El registro de la pública no fue confirmado.");
        }
    }

    @FXML
    private void agregarDigito(ActionEvent evento) {
        if (!puedeIngresarCodigo() || digitos == codigo.length) { return; }
        String texto = ((Button) evento.getSource()).getText();
        if (texto.length() == 1 && texto.charAt(0) >= '0' && texto.charAt(0) <= '9') {
            codigo[digitos++] = texto.charAt(0);
            mostrarCodigo(); actualizarControles();
        }
    }

    @FXML
    private void borrarUltimo() {
        if (puedeIngresarCodigo() && digitos > 0) {
            codigo[--digitos] = '\0'; mostrarCodigo(); actualizarControles();
        }
    }

    @FXML
    private void limpiarCodigo() {
        Arrays.fill(codigo, '\0'); digitos = 0; mostrarCodigo(); actualizarControles();
    }

    private void mostrarCodigo() {
        char[] puntos = new char[digitos]; Arrays.fill(puntos, '•'); codigoVisible.setText(new String(puntos));
    }

    @FXML
    private void confirmarDecision() {
        if (!puedeIngresarCodigo() || digitos != codigo.length) { return; }
        char[] entrada = codigo.clone(); limpiarCodigo();
        DecisionPendiente actual = pendiente;
        operacionEnCurso = true;
        estado.setText("Confirmando la decisión firmada..."); actualizarControles();
        Task<EstadoOrden> tarea = new Task<EstadoOrden>() {
            @Override
            protected EstadoOrden call() throws IOException, GeneralSecurityException {
                try { return servicio.confirmar(sesion, actual, entrada); }
                finally { Arrays.fill(entrada, '\0'); }
            }
        };
        tarea.setOnSucceeded(evento -> {
            operacionEnCurso = false;
            estadoConfirmado = tarea.getValue(); actualizarPendientes = true;
            descartarPendiente(); limpiarSecretos(); caducidad.stop();
            if (!ventanaCerrada) {
                Alertas.informacion(estado, "Decisión confirmada. La orden quedó " + estadoConfirmado.name() + ".");
                botonVolver.setText("Volver a pendientes"); actualizarControles();
            }
        });
        tarea.setOnFailed(evento -> {
            operacionEnCurso = false;
            if (ventanaCerrada) { descartarPendiente(); return; }
            tratarError(tarea.getException(), true);
        });
        iniciarTarea(tarea, "securevault-confirmar-decision");
    }

    private void tratarError(Throwable causa, boolean confirmando) {
        limpiarSecretos();
        if (causa instanceof ExcepcionDecisionNoConfirmada) {
            resultadoSinConfirmar = true; actualizarPendientes = true;
            descartarPendiente(); caducidad.stop();
            Alertas.advertencia(estado, causa.getMessage() + " No se permitirá otro envío de este folio durante esta sesión.");
            botonVolver.setText("Volver a pendientes");
        } else if (causa instanceof ExcepcionDecisionOrden) {
            CodigoError error = ((ExcepcionDecisionOrden) causa).getCodigoError();
            if (error == CodigoError.TOKEN_INVALIDO) { sesionRechazada = true; }
            if (error == CodigoError.ORDEN_NO_DISPONIBLE || error == CodigoError.INTEGRIDAD_ORDEN_INVALIDA
                    || error == CodigoError.PERMISO_DENEGADO) {
                ordenNoDisponible = true; actualizarPendientes = true;
            }
            if (confirmando && error == CodigoError.AUTENTICACION_INVALIDA && pendiente != null
                    && !pendiente.haExpirado() && !sesionRechazada) {
                if (++intentos >= 5) {
                    descartarPendiente();
                    Alertas.advertencia(estado, "Se agotaron los intentos. Introduce de nuevo la contraseña para solicitar otro código.");
                } else { Alertas.advertencia(estado, causa.getMessage()); }
            } else {
                descartarPendiente(); Alertas.error(estado, causa.getMessage());
            }
        } else if (causa instanceof IllegalStateException || sesion.haExpirado()) {
            if (sesion.haExpirado()) { sesionRechazada = true; }
            descartarPendiente();
            Alertas.advertencia(estado, sesionRechazada ? "La sesión venció. Inicia sesión de nuevo."
                    : "El código ya no está disponible. Solicita uno nuevo.");
        } else if (causa instanceof GeneralSecurityException) {
            descartarPendiente(); Alertas.error(estado, "No se pudo verificar el archivo o firmar la decisión. Revisa tu archivo de firma."
                    + PREFIJO_CAUSA + registrarCausa(causa));
        } else {
            descartarPendiente();
            Alertas.error(estado, "No se pudo preparar la firma o solicitar el código. Revisa el archivo, la contraseña y la conexión."
                    + (crearArchivo ? "" : " Conserva el mismo archivo para volver a intentarlo.")
                    + PREFIJO_CAUSA + registrarCausa(causa));
        }
        programarCaducidad(); actualizarControles();
    }

    private static String registrarCausa(Throwable causa) {
        REGISTRO.log(Level.SEVERE, MENSAJE_FALLA_DECISION, causa);
        String descripcion = CAUSA_DESCONOCIDA;
        if (causa != null) {
            Throwable raiz = causa;
            boolean tieneCausaInterna = raiz.getCause() != null && raiz.getCause() != raiz;
            while (tieneCausaInterna) {
                raiz = raiz.getCause();
                tieneCausaInterna = raiz.getCause() != null && raiz.getCause() != raiz;
            }
            String mensajeRaiz = raiz.getMessage();
            boolean tieneMensaje = mensajeRaiz != null && !mensajeRaiz.isEmpty();
            descripcion = raiz.getClass().getSimpleName();
            if (tieneMensaje) {
                descripcion = descripcion + SEPARADOR_CAUSA + mensajeRaiz;
            }
        }
        return descripcion;
    }

    @FXML
    private void solicitarNuevoCodigo() {
        if (operacionEnCurso || estadoConfirmado != null || resultadoSinConfirmar || ordenNoDisponible || !sesionDisponible()) { return; }
        descartarPendiente(); limpiarSecretos(); programarCaducidad();
        estado.setText("Introduce de nuevo la contraseña para firmar y solicitar otro código."); actualizarControles();
    }

    private boolean puedePreparar() {
        return !operacionEnCurso && pendiente == null && estadoConfirmado == null && !resultadoSinConfirmar
                && !ordenNoDisponible && !ventanaCerrada && sesionDisponible();
    }

    private boolean puedeIngresarCodigo() {
        if (operacionEnCurso || pendiente == null || ventanaCerrada || !sesionDisponible()) { return false; }
        if (pendiente.haExpirado()) { vencerCodigo(); return false; }
        return true;
    }

    private boolean sesionDisponible() {
        if (sesion == null || sesionRechazada || sesion.haExpirado()) {
            if (sesion != null) {
                sesionRechazada = true; limpiarSecretos();
                if (!operacionEnCurso) { descartarPendiente(); }
                Alertas.advertencia(estado, "La sesión venció. Inicia sesión de nuevo."); actualizarControles();
            }
            return false;
        }
        return true;
    }

    private void validarSesionTrabajo() {
        if (sesion.haExpirado()) { throw new IllegalStateException("La sesión venció."); }
    }

    private void programarCaducidad() {
        caducidad.stop();
        if (sesion == null || ventanaCerrada || estadoConfirmado != null || resultadoSinConfirmar) { return; }
        long plazo = sesion.getFechaExpiracionEpochMs();
        if (pendiente != null) { plazo = Math.min(plazo, pendiente.getExpiraEnMs()); }
        caducidad.setDuration(Duration.millis(Math.max(1, plazo - System.currentTimeMillis())));
        caducidad.setOnFinished(evento -> {
            if (sesion.haExpirado()) { sesionDisponible(); }
            else if (!operacionEnCurso) { vencerCodigo(); }
        });
        caducidad.playFromStart();
    }

    private void vencerCodigo() {
        descartarPendiente(); limpiarSecretos();
        Alertas.advertencia(estado, "El código venció. Introduce de nuevo la contraseña para solicitar otro.");
        programarCaducidad(); actualizarControles();
    }

    private void ajustarArchivoCreado(boolean creado) {
        if (creado) { crearArchivo = false; mostrarConfirmacion(false); }
    }

    private void descartarPendiente() {
        if (pendiente != null) { pendiente.close(); pendiente = null; }
    }

    private void limpiarSecretos() {
        contrasena.clear(); confirmacionContrasena.clear(); limpiarCodigo();
    }

    private void mostrarConfirmacion(boolean mostrar) {
        etiquetaConfirmacion.setVisible(mostrar); etiquetaConfirmacion.setManaged(mostrar);
        confirmacionContrasena.setVisible(mostrar); confirmacionContrasena.setManaged(mostrar);
    }

    private void actualizarControles() {
        boolean bloqueado = operacionEnCurso || sesion == null || sesionRechazada || sesion.haExpirado()
                || estadoConfirmado != null || resultadoSinConfirmar || ordenNoDisponible || ventanaCerrada;
        panelFirma.setVisible(pendiente == null); panelFirma.setManaged(pendiente == null);
        panelFirma.setDisable(bloqueado);
        panelMfa.setVisible(pendiente != null); panelMfa.setManaged(pendiente != null);
        panelMfa.setDisable(bloqueado);
        botonSolicitar.setDisable(bloqueado || archivo == null || pendiente != null);
        botonConfirmar.setDisable(bloqueado || pendiente == null || digitos != 6);
        botonNuevoCodigo.setDisable(bloqueado);
        botonVolver.setDisable(operacionEnCurso);
    }

    private static void iniciarTarea(Task<?> tarea, String nombre) {
        Thread hilo = new Thread(tarea, nombre); hilo.setDaemon(true); hilo.start();
    }

    @FXML
    private void volver() {
        if (!operacionEnCurso) { ((Stage) estado.getScene().getWindow()).close(); }
    }
}
