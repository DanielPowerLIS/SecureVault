package securevault.cliente.operador;

import java.io.IOException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Objects;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.stage.Stage;
import javafx.stage.WindowEvent;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.protocolo.CodigoError;

/**
 *
 * @author adair
 */
public final class ConsultaOrdenesControlador {

    private enum Movimiento { ACTUALIZAR, AVANZAR, RETROCEDER }

    private static final DateTimeFormatter FORMATO_FECHA =
            DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")
                    .withZone(ZoneId.systemDefault());

    @FXML private TableView<ResumenOrden> tablaOrdenes;
    @FXML private TableColumn<ResumenOrden, String> columnaFolio;
    @FXML private TableColumn<ResumenOrden, String> columnaMonto;
    @FXML private TableColumn<ResumenOrden, String> columnaBeneficiario;
    @FXML private TableColumn<ResumenOrden, String> columnaEstado;
    @FXML private TableColumn<ResumenOrden, String> columnaFecha;
    @FXML private TableColumn<ResumenOrden, String> columnaDescripcion;
    @FXML private Label etiquetaPagina;
    @FXML private Label estadoConsulta;
    @FXML private Button botonActualizar;
    @FXML private Button botonAnterior;
    @FXML private Button botonSiguiente;
    @FXML private Button botonCerrar;

    private final Deque<Long> cursoresAnteriores = new ArrayDeque<>();
    private ConexionServidor conexion;
    private SesionUsuario sesion;
    private PaginaOrdenes paginaActual;
    private int numeroPagina;
    private boolean consultaEnCurso;
    private boolean siguientesAgotados;
    private boolean sesionRechazada;
    private boolean accesoDenegado;

    @FXML
    private void initialize() {
        columnaFolio.setCellValueFactory(celda ->
                new ReadOnlyStringWrapper(celda.getValue().getFolio().toString()));
        columnaMonto.setCellValueFactory(celda ->
                new ReadOnlyStringWrapper(celda.getValue().getMonto().toString()));
        columnaBeneficiario.setCellValueFactory(celda ->
                new ReadOnlyStringWrapper(celda.getValue().getBeneficiario().toString()));
        columnaEstado.setCellValueFactory(celda ->
                new ReadOnlyStringWrapper(celda.getValue().getEstado().name()));
        columnaFecha.setCellValueFactory(celda -> new ReadOnlyStringWrapper(
                FORMATO_FECHA.format(Instant.ofEpochMilli(
                        celda.getValue().getFechaCreacionEpochMs()))));
        columnaDescripcion.setCellValueFactory(celda ->
                new ReadOnlyStringWrapper(celda.getValue().getDescripcion().toString()));
        tablaOrdenes.setPlaceholder(new Label("Pulsa Actualizar para consultar tus órdenes."));
    }

    public void configurar(ConexionServidor conexion, SesionUsuario sesion) {
        this.conexion = Objects.requireNonNull(conexion);
        this.sesion = Objects.requireNonNull(sesion);
        if (!"OPERADOR".equals(sesion.getRol().getCodigoRol())) {
            throw new IllegalArgumentException("Se requiere una sesión de operador.");
        }
        sesionRechazada = sesion.haExpirado();
        estadoConsulta.setText(sesionRechazada
                ? "La sesión venció. Inicia sesión de nuevo."
                : "Las órdenes se muestran por folio ascendente.");
        actualizarControles();
    }

    public void configurarVentana(Stage ventana) {
        ventana.addEventHandler(WindowEvent.WINDOW_SHOWN, evento -> actualizar());
        ventana.addEventFilter(WindowEvent.WINDOW_CLOSE_REQUEST, evento -> {
            if (consultaEnCurso) {
                evento.consume();
            }
        });
        ventana.addEventHandler(WindowEvent.WINDOW_HIDDEN,
                evento -> tablaOrdenes.getItems().clear());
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
        if (consultaEnCurso || sesionRechazada || accesoDenegado || sesion == null) {
            return;
        }
        if (sesion.haExpirado()) {
            sesionRechazada = true;
            borrarPagina();
            estadoConsulta.setText("La sesión venció. Inicia sesión de nuevo.");
            actualizarControles();
            return;
        }
        consultaEnCurso = true;
        estadoConsulta.setText("Consultando tus órdenes...");
        actualizarControles();
        Task<PaginaOrdenes> consulta = new Task<PaginaOrdenes>() {
            @Override
            protected PaginaOrdenes call() throws IOException {
                return new ServicioConsultaOrdenes(conexion).consultarPropias(
                        sesion, cursor, PaginaOrdenes.MAXIMO_ORDENES);
            }
        };
        consulta.setOnSucceeded(evento -> {
            consultaEnCurso = false;
            PaginaOrdenes paginaRecibida = consulta.getValue();
            if (movimiento == Movimiento.AVANZAR && paginaRecibida.getOrdenes().isEmpty()) {
                siguientesAgotados = true;
                estadoConsulta.setText("No hay más órdenes después de esta página.");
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
                paginaActual = paginaRecibida;
                siguientesAgotados = false;
                tablaOrdenes.setItems(FXCollections.observableArrayList(paginaActual.getOrdenes()));
                tablaOrdenes.setPlaceholder(new Label("No tienes órdenes registradas."));
                etiquetaPagina.setText("Página " + numeroPagina);
                estadoConsulta.setText("Órdenes en esta página: " + paginaActual.getOrdenes().size());
            }
            actualizarControles();
        });
        consulta.setOnFailed(evento -> {
            consultaEnCurso = false;
            Throwable causa = consulta.getException();
            if (causa instanceof ExcepcionConsultaOrdenes) {
                CodigoError codigo = ((ExcepcionConsultaOrdenes) causa).getCodigoError();
                sesionRechazada = codigo == CodigoError.TOKEN_INVALIDO;
                accesoDenegado = codigo == CodigoError.PERMISO_DENEGADO;
                if (sesionRechazada || accesoDenegado) {
                    borrarPagina();
                }
                estadoConsulta.setText(causa.getMessage());
            } else if (causa instanceof IllegalStateException) {
                sesionRechazada = true;
                borrarPagina();
                estadoConsulta.setText("La sesión venció. Inicia sesión de nuevo.");
            } else {
                estadoConsulta.setText("No se pudo completar la consulta."
                        + (paginaActual == null ? "" : " Se conserva la última página consultada."));
            }
            actualizarControles();
        });
        Thread hilo = new Thread(consulta, "securevault-consulta-ordenes");
        hilo.setDaemon(true);
        hilo.start();
    }

    private void borrarPagina() {
        tablaOrdenes.getItems().clear();
        paginaActual = null;
        cursoresAnteriores.clear();
        numeroPagina = 0;
        etiquetaPagina.setText("Sin consulta");
    }

    private void actualizarControles() {
        boolean bloqueado = consultaEnCurso || sesionRechazada || accesoDenegado
                || sesion == null || sesion.haExpirado();
        botonActualizar.setDisable(bloqueado);
        botonAnterior.setDisable(bloqueado || cursoresAnteriores.isEmpty());
        botonSiguiente.setDisable(bloqueado || paginaActual == null
                || !paginaActual.puedeHaberMas() || siguientesAgotados);
        botonCerrar.setDisable(consultaEnCurso);
        tablaOrdenes.setDisable(consultaEnCurso || sesionRechazada || accesoDenegado);
    }

    @FXML
    private void cerrarConsulta() {
        if (!consultaEnCurso) {
            ((Stage) estadoConsulta.getScene().getWindow()).close();
        }
    }
}
