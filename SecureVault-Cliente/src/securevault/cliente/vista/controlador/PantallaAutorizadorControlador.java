package securevault.cliente.vista.controlador;

import java.io.IOException;
import java.net.URL;
import java.security.PublicKey;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.Set;
import java.util.Objects;
import java.util.ResourceBundle;
import javafx.animation.PauseTransition;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.concurrent.Task;
import javafx.event.EventHandler;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.fxml.Initializable;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.WindowEvent;
import javafx.util.Duration;
import securevault.cliente.operador.ExcepcionConsultaOrdenes;
import securevault.cliente.operador.PaginaOrdenes;
import securevault.cliente.operador.ServicioConsultaOrdenes;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.vista.Alertas;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;

/**
 * FXML Controller class
 *
 * @author jdani
 */
public class PantallaAutorizadorControlador implements Initializable {

    private enum Movimiento { ACTUALIZAR, AVANZAR, RETROCEDER }

    private static final DateTimeFormatter FORMATO_FECHA = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    @FXML private Button botonActualizar;
    @FXML private Button botonCerrarSesion;
    @FXML private TableView<ResumenOrden> tablaOrdenes;
    @FXML private TableColumn<ResumenOrden, String> columnaFolio;
    @FXML private TableColumn<ResumenOrden, String> columnaSolicitante;
    @FXML private TableColumn<ResumenOrden, String> columnaFecha;
    @FXML private TableColumn<ResumenOrden, String> columnaMonto;
    @FXML private TableColumn<ResumenOrden, String> columnaBeneficiario;
    @FXML private TableColumn<ResumenOrden, String> columnaDescripcion;
    @FXML private Label etiquetaSesion;
    @FXML private Label etiquetaPagina;
    @FXML private Label estado;
    @FXML private Label avisoDecision;
    @FXML private Button botonVerDetalle;
    @FXML private Button botonAnterior;
    @FXML private Button botonSiguiente;

    private final Deque<Long> cursoresAnteriores = new ArrayDeque<>();
    private final Set<Long> decisionesSinConfirmar = new HashSet<>();
    private final PauseTransition caducidad = new PauseTransition();
    private ConexionServidor conexion;
    private PublicKey llavePublicaServidor;
    private SesionUsuario sesion;
    private PaginaOrdenes paginaActual;
    private int numeroPagina;
    private boolean consultaIniciada;
    private boolean consultaEnCurso;
    private boolean detalleAbierto;
    private boolean cierreEnCurso;
    private boolean siguientesAgotados;
    private boolean sesionRechazada;
    private boolean accesoDenegado;
    private boolean ventanaCerrada;
    private Stage ventana;
    private Parent raizVista;
    private EventHandler<WindowEvent> alCerrar;
    private EventHandler<WindowEvent> alOcultar;

    /**
     * Initializes the controller class.
     */
    @Override
    public void initialize(URL url, ResourceBundle rb) {
        columnaFolio.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().getFolio().toString()));
        columnaSolicitante.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().getSolicitanteId().toString()));
        columnaFecha.setCellValueFactory(c -> new ReadOnlyStringWrapper(FORMATO_FECHA.format(
                Instant.ofEpochMilli(c.getValue().getFechaCreacionEpochMs()))));
        columnaMonto.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().getMonto().toString()));
        columnaBeneficiario.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().getBeneficiario().toString()));
        columnaDescripcion.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().getDescripcion().toString()));
        for (TableColumn<ResumenOrden, ?> columna : tablaOrdenes.getColumns()) {
            columna.setSortable(false);
        }
        tablaOrdenes.setPlaceholder(new Label("Pulsa Actualizar para consultar las órdenes pendientes."));
        tablaOrdenes.getSelectionModel().selectedItemProperty().addListener((o, anterior, seleccionada) -> actualizarControles());
        actualizarControles();
    }

    public void configurar(ConexionServidor conexion, PublicKey llavePublicaServidor, SesionUsuario sesion) {
        Objects.requireNonNull(sesion, "La sesión es obligatoria.");
        if (!"AUTORIZADOR".equals(sesion.getRol().getCodigoRol())) {
            throw new IllegalArgumentException("La pantalla requiere una sesión de autorizador.");
        }
        this.conexion = Objects.requireNonNull(conexion);
        this.llavePublicaServidor = Objects.requireNonNull(llavePublicaServidor);
        this.sesion = sesion;
        etiquetaSesion.setText(sesion.getNombreUsuario() + " · AUTORIZADOR · Sesión hasta "
                + FORMATO_FECHA.format(Instant.ofEpochMilli(sesion.getFechaExpiracionEpochMs())));
        sesionRechazada = sesion.haExpirado();
        if (sesionRechazada) {
            Alertas.advertencia(estado, "La sesión venció. Inicia sesión de nuevo.");
        } else {
            estado.setText("Las órdenes pendientes se muestran por folio ascendente.");
            Alertas.informacion(estado, "Sesión iniciada correctamente.");
        }
        caducidad.setOnFinished(evento -> rechazarSesion());
        if (!sesionRechazada) {
            caducidad.setDuration(Duration.millis(Math.max(1, sesion.getFechaExpiracionEpochMs() - System.currentTimeMillis())));
            caducidad.playFromStart();
        }
        actualizarControles();
    }

    public void configurarVentana(Stage ventana) {
        if (this.ventana != null) {
            throw new IllegalStateException("La ventana ya está configurada.");
        }
        this.ventana = Objects.requireNonNull(ventana);
        raizVista = estado.getScene().getRoot();
        alCerrar = evento -> {
            if (vistaActiva() && (consultaEnCurso || detalleAbierto || cierreEnCurso)) {
                evento.consume();
            }
        };
        alOcultar = evento -> {
            if (vistaActiva()) {
                ventanaCerrada = true;
                caducidad.stop();
                borrarPagina();
                quitarManejadoresVentana();
            }
        };
        ventana.addEventFilter(WindowEvent.WINDOW_CLOSE_REQUEST, alCerrar);
        ventana.addEventHandler(WindowEvent.WINDOW_HIDDEN, alOcultar);
    }

    public void iniciarConsulta() {
        if (!consultaIniciada) {
            consultaIniciada = true;
            actualizar();
        }
    }

    public boolean requiereIniciarSesion() {
        return sesionRechazada;
    }

    @FXML
    private void actualizar() {
        consultarPagina(0, Movimiento.ACTUALIZAR);
    }

    @FXML
    private void siguientePagina() {
        if (paginaActual != null && paginaActual.puedeHaberMas() && !siguientesAgotados) {
            consultarPagina(paginaActual.getSiguienteFolio(), Movimiento.AVANZAR);
        }
    }

    @FXML
    private void anteriorPagina() {
        if (!cursoresAnteriores.isEmpty()) {
            consultarPagina(cursoresAnteriores.peek(), Movimiento.RETROCEDER);
        }
    }

    private void consultarPagina(long cursor, Movimiento movimiento) {
        if (consultaEnCurso || detalleAbierto || cierreEnCurso || accesoDenegado
                || ventanaCerrada || !sesionDisponible()) {
            return;
        }
        consultaEnCurso = true;
        estado.setText("Consultando órdenes pendientes...");
        actualizarControles();
        SesionUsuario sesionActual = sesion;
        Task<PaginaOrdenes> consulta = new Task<PaginaOrdenes>() {
            @Override
            protected PaginaOrdenes call() throws IOException {
                return new ServicioConsultaOrdenes(conexion).consultarPendientes(
                        sesionActual, cursor, PaginaOrdenes.MAXIMO_ORDENES);
            }
        };
        consulta.setOnSucceeded(evento -> {
            consultaEnCurso = false;
            if (ventanaCerrada || !vistaActiva() || !sesionDisponible()) {
                actualizarControles();
                return;
            }
            PaginaOrdenes recibida = consulta.getValue();
            if (movimiento == Movimiento.AVANZAR && recibida.getOrdenes().isEmpty()) {
                siguientesAgotados = true;
                Alertas.informacion(estado, "No hay más órdenes pendientes después de esta página.");
            } else {
                if (movimiento == Movimiento.ACTUALIZAR) {
                    cursoresAnteriores.clear();
                    numeroPagina = 1;
                } else if (movimiento == Movimiento.AVANZAR) {
                    cursoresAnteriores.push(paginaActual.getFolioPosterior());
                    numeroPagina++;
                } else {
                    cursoresAnteriores.pop();
                    numeroPagina--;
                }
                paginaActual = recibida;
                siguientesAgotados = false;
                tablaOrdenes.setItems(FXCollections.observableArrayList(recibida.getOrdenes()));
                tablaOrdenes.setPlaceholder(new Label("No hay órdenes pendientes para autorizar."));
                etiquetaPagina.setText("Página " + numeroPagina);
                estado.setText("Órdenes pendientes en esta página: " + recibida.getOrdenes().size());
            }
            actualizarControles();
        });
        consulta.setOnFailed(evento -> {
            consultaEnCurso = false;
            if (ventanaCerrada || !vistaActiva()) {
                return;
            }
            if (!sesionDisponible()) {
                actualizarControles();
                return;
            }
            Throwable causa = consulta.getException();
            if (causa instanceof ExcepcionConsultaOrdenes) {
                CodigoError codigo = ((ExcepcionConsultaOrdenes) causa).getCodigoError();
                sesionRechazada = codigo == CodigoError.TOKEN_INVALIDO;
                accesoDenegado = codigo == CodigoError.PERMISO_DENEGADO;
                if (sesionRechazada || accesoDenegado) {
                    borrarPagina();
                }
                Alertas.advertencia(estado, causa.getMessage());
            } else if (causa instanceof IllegalStateException) {
                rechazarSesion();
            } else {
                Alertas.error(estado, "No se pudo completar la consulta."
                        + (paginaActual == null ? "" : " Se conserva la última página consultada."));
            }
            actualizarControles();
        });
        iniciarTarea(consulta, "securevault-pendientes-autorizador");
    }

    @FXML
    private void verDetalle() {
        if (consultaEnCurso || detalleAbierto || cierreEnCurso || accesoDenegado
                || ventanaCerrada || !sesionDisponible()) {
            return;
        }
        ResumenOrden seleccionada = tablaOrdenes.getSelectionModel().getSelectedItem();
        if (seleccionada == null) {
            return;
        }
        boolean refrescar = false;
        try {
            FXMLLoader cargador = new FXMLLoader(getClass().getResource(
                    "/securevault/cliente/vista/fxml/PantallaDetalleOrden.fxml"));
            Parent raiz = cargador.load();
            PantallaDetalleOrdenControlador controlador = cargador.getController();
            controlador.configurarPendiente(conexion, sesion, seleccionada.getFolio());
            controlador.habilitarDecisiones(llavePublicaServidor,
                    decisionesSinConfirmar.contains(seleccionada.getFolio().getNumeroFolio()));
            Stage detalle = new Stage();
            detalle.initOwner(ventana);
            detalle.initModality(Modality.WINDOW_MODAL);
            detalle.setTitle("Detalle de la orden pendiente " + seleccionada.getFolio());
            detalle.setScene(new Scene(raiz));
            controlador.configurarVentana(detalle);
            detalleAbierto = true;
            actualizarControles();
            detalle.showAndWait();
            registrarResultadoDetalle(seleccionada, controlador);
            refrescar = controlador.debeActualizarPendientes();
            if (controlador.requiereIniciarSesion()) {
                rechazarSesion();
            }
        } catch (IOException | IllegalArgumentException excepcion) {
            Alertas.error(estado, "No se pudo abrir el detalle. Se conserva la página consultada.");
        } finally {
            detalleAbierto = false;
            sesionDisponible();
            actualizarControles();
        }
        if (refrescar && sesionDisponible() && !accesoDenegado && !ventanaCerrada) { actualizar(); }
    }

    private void registrarResultadoDetalle(ResumenOrden seleccionada, PantallaDetalleOrdenControlador controlador) {
        if (controlador.hayDecisionSinConfirmar()) {
            decisionesSinConfirmar.add(seleccionada.getFolio().getNumeroFolio());
            avisoDecision.setText("");
        } else if (controlador.getEstadoConfirmado() != null) {
            avisoDecision.setText("");
        } else if (controlador.debeActualizarPendientes()) {
            Alertas.advertencia(avisoDecision, "La orden " + seleccionada.getFolio() + " debe consultarse de nuevo antes de decidir.");
        }
    }

    private boolean sesionDisponible() {
        if (sesion == null || sesionRechazada || sesion.haExpirado()) {
            if (sesion != null) {
                rechazarSesion();
            }
            return false;
        }
        return true;
    }

    private void rechazarSesion() {
        sesionRechazada = true;
        borrarPagina();
        Alertas.advertencia(estado, "La sesión ya no es válida. Cierra sesión e ingresa de nuevo.");
        actualizarControles();
    }

    private void borrarPagina() {
        tablaOrdenes.getItems().clear();
        paginaActual = null;
        cursoresAnteriores.clear();
        numeroPagina = 0;
        etiquetaPagina.setText("Sin consulta");
    }

    private void actualizarControles() {
        boolean ocupado = consultaEnCurso || detalleAbierto || cierreEnCurso;
        boolean bloqueado = ocupado || sesionRechazada || accesoDenegado || ventanaCerrada
                || sesion == null || sesion.haExpirado();
        botonActualizar.setDisable(bloqueado);
        botonAnterior.setDisable(bloqueado || cursoresAnteriores.isEmpty());
        botonSiguiente.setDisable(bloqueado || paginaActual == null || !paginaActual.puedeHaberMas() || siguientesAgotados);
        botonVerDetalle.setDisable(bloqueado || tablaOrdenes.getSelectionModel().getSelectedItem() == null);
        botonCerrarSesion.setDisable(ocupado);
        tablaOrdenes.setDisable(bloqueado);
    }

    @FXML
    private void cerrarSesion() {
        if (consultaEnCurso || detalleAbierto || cierreEnCurso || ventanaCerrada
                || conexion == null || llavePublicaServidor == null) {
            return;
        }
        SesionUsuario anterior = sesion;
        sesion = null;
        caducidad.stop();
        borrarPagina();
        etiquetaSesion.setText("");
        avisoDecision.setText("");
        decisionesSinConfirmar.clear();
        if (anterior == null) {
            regresarAlLogin("Sesión cerrada en este equipo.");
            return;
        }
        cierreEnCurso = true;
        estado.setText("Cerrando sesión...");
        actualizarControles();
        Mensaje peticion = new Mensaje(TipoMensaje.CERRAR_SESION,
                Collections.singletonMap(Mensaje.CAMPO_TOKEN, anterior.getTokenSesion()));
        Task<String> cierre = new Task<String>() {
            @Override
            protected String call() throws IOException {
                Mensaje respuesta = conexion.enviar(peticion);
                if (respuesta != null && ((respuesta.getTipo() == TipoMensaje.RESPUESTA_EXITOSA
                        && respuesta.getCampos().isEmpty()) || (respuesta.esError()
                        && respuesta.getCampos().keySet().equals(Collections.singleton(Mensaje.CAMPO_CODIGO_ERROR))
                        && respuesta.getCodigoError() == CodigoError.TOKEN_INVALIDO))) {
                    return "Sesión cerrada.";
                }
                return "La sesión se cerró en este equipo, pero el servidor no confirmó la revocación.";
            }
        };
        cierre.setOnSucceeded(evento -> regresarAlLogin(cierre.getValue()));
        cierre.setOnFailed(evento -> regresarAlLogin(
                "La sesión se cerró en este equipo, pero no se pudo avisar al servidor."));
        iniciarTarea(cierre, "securevault-cierre-autorizador");
    }

    private void regresarAlLogin(String mensaje) {
        if (ventanaCerrada || !vistaActiva()) {
            cierreEnCurso = false;
            return;
        }
        try {
            FXMLLoader cargador = new FXMLLoader(getClass().getResource("/securevault/cliente/vista/fxml/PantallaLogin.fxml"));
            Parent vista = cargador.load();
            LoginControlador controlador = cargador.getController();
            controlador.configurar(conexion, llavePublicaServidor);
            if ("Sesión cerrada.".equals(mensaje)) {
                controlador.mostrarEstado(mensaje);
            } else {
                controlador.mostrarAdvertencia(mensaje);
            }
            quitarManejadoresVentana();
            ventana.setScene(new Scene(vista));
            ventana.setTitle("SecureVault - Inicio de sesión");
            ventana.sizeToScene();
        } catch (IOException excepcion) {
            Alertas.error(estado, mensaje + " No se pudo abrir el inicio de sesión. Pulsa Cerrar sesión para intentarlo de nuevo.");
        } finally {
            cierreEnCurso = false;
            actualizarControles();
        }
    }

    private boolean vistaActiva() {
        return ventana != null && ventana.getScene() != null && ventana.getScene().getRoot() == raizVista;
    }

    private void quitarManejadoresVentana() {
        ventana.removeEventFilter(WindowEvent.WINDOW_CLOSE_REQUEST, alCerrar);
        ventana.removeEventHandler(WindowEvent.WINDOW_HIDDEN, alOcultar);
    }

    private static void iniciarTarea(Task<?> tarea, String nombre) {
        Thread hilo = new Thread(tarea, nombre);
        hilo.setDaemon(true);
        hilo.start();
    }
}
