package securevault.cliente.auditor;

import java.io.IOException;
import java.security.PublicKey;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.Button;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.stage.Stage;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.vista.Alertas;
import securevault.cliente.vista.controlador.LoginControlador;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;

public final class AuditorControlador {

    private static final DateTimeFormatter FORMATO_FECHA =
            DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss");

    private static final String RUTA_PANTALLA_LOGIN =
            "/securevault/cliente/vista/fxml/PantallaLogin.fxml";
    private static final String TITULO_LOGIN = "SecureVault - Inicio de sesión";
    private static final String MENSAJE_SESION_CERRADA = "Sesión cerrada.";
    private static final String MENSAJE_CIERRE_SIN_CONFIRMAR =
            "La sesión se cerró en este equipo, "
            + "pero el servidor no confirmó la revocación.";
    private static final String MENSAJE_CIERRE_SIN_AVISO =
            "La sesión se cerró en este equipo, "
            + "pero no se pudo avisar al servidor.";
    private static final String MENSAJE_LOGIN_NO_ABRE =
            "No se pudo abrir el inicio de sesión.";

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
    private TableColumn<RegistroBitacora, String> columnaDetalle;

    @FXML
    private Label estado;

    @FXML
    private Button botonAnterior;

    @FXML
    private Button botonSiguiente;

    @FXML
    private Label pagina;

    private final List<Long> cursores = new ArrayList<>();
    private int indicePagina;
    private long ultimoEvento;
    private boolean hayMas;
    private boolean modoAuditoria;

    private ConexionServidor conexion;
    private PublicKey llavePublicaServidor;
    private String token;

    public void configurar(
            ConexionServidor conexion,
            PublicKey llavePublicaServidor,
            String token) {
        this.conexion = Objects.requireNonNull(conexion);
        this.llavePublicaServidor =
                Objects.requireNonNull(llavePublicaServidor);
        this.token = Objects.requireNonNull(token);
        Alertas.informacion(estado, "Sesión iniciada correctamente.");
    }

    public void mostrarRegistros(List<RegistroBitacora> registros) {
        tabla.setItems(FXCollections.observableArrayList(registros));
        tabla.refresh();
    }

    public void mostrarEstado(String mensaje) {
        Alertas.informacion(estado, Objects.requireNonNull(mensaje));
    }

    @FXML
    private void initialize() {
        cursores.add(0L);
        actualizarControles();
        columnaFecha.setCellValueFactory(celda ->
                new ReadOnlyStringWrapper(celda.getValue().getFecha()));
        columnaUsuario.setCellValueFactory(celda ->
                new ReadOnlyStringWrapper(celda.getValue().getUsuario()));
        columnaAccion.setCellValueFactory(celda ->
                new ReadOnlyStringWrapper(celda.getValue().getAccion()));
        columnaResultado.setCellValueFactory(celda ->
                new ReadOnlyObjectWrapper<>(celda.getValue().getEstado()));
        columnaResultado.setCellFactory(columna ->
                new CeldaEstadoIntegridad());
        columnaDetalle.setCellValueFactory(celda ->
                new ReadOnlyStringWrapper(
                        celda.getValue().getDetalleMostrado()));
    }

    @FXML
    private void consultarBitacora() {
        cargarPagina(0, 0, false, false);
    }

    @FXML
    private void auditarIntegridad() {
        cargarPagina(cursores.get(indicePagina), indicePagina, true, true);
    }

    @FXML
    private void paginaAnterior() {
        if (indicePagina > 0) {
            cargarPagina(cursores.get(indicePagina - 1), indicePagina - 1, modoAuditoria, false);
        }
    }

    @FXML
    private void paginaSiguiente() {
        if (hayMas) {
            cargarPagina(ultimoEvento, indicePagina + 1, modoAuditoria, false);
        }
    }

    private void cargarPagina(long posterior, int indice, boolean auditar, boolean anunciar) {
        if (!dependenciasConfiguradas()) {
            Alertas.error(estado, "La conexión o la sesión no está configurada.");
            return;
        }
        try {
            TipoMensaje tipo = auditar ? TipoMensaje.EJECUTAR_AUDITORIA : TipoMensaje.CONSULTAR_BITACORA;
            Map<String, String> campos = new LinkedHashMap<>(crearPeticion(tipo).getCampos());
            campos.put("eventoPosterior", Long.toString(posterior));
            Mensaje respuesta = conexion.enviar(new Mensaje(tipo, campos));
            if (!esRespuestaExitosa(respuesta)) {
                mostrarError(respuesta);
                return;
            }
            int cantidad = leerCantidad(respuesta);
            String valorHayMas = respuesta.getCampo("hayMas");
            if (!"true".equals(valorHayMas) && !"false".equals(valorHayMas)) {
                throw new IllegalArgumentException("La información de la página no es válida.");
            }
            boolean siguiente = Boolean.parseBoolean(valorHayMas);
            long ultimo = Long.parseLong(respuesta.getCampo("ultimoEventoId"));
            if ((cantidad == 0 && ultimo != posterior) || (siguiente && cantidad != 8)) {
                throw new IllegalArgumentException("La información de la página no es válida.");
            }
            int totalAuditados = 0;
            int totalCorrompidos = 0;
            if (auditar) {
                totalAuditados = Integer.parseInt(respuesta.getCampo("totalAuditados"));
                totalCorrompidos = Integer.parseInt(respuesta.getCampo("totalCorrompidos"));
                if (totalAuditados < cantidad || totalCorrompidos < 0 || totalCorrompidos > totalAuditados) {
                    throw new IllegalArgumentException("El resumen de auditoría no es válido.");
                }
            }
            Map<Long, RegistroBitacora> existentes = new HashMap<>();
            for (RegistroBitacora registro : tabla.getItems()) {
                existentes.put(registro.getEventoId(), registro);
            }
            List<RegistroBitacora> registros = new ArrayList<>();
            Map<Long, String> detallesAuditoria = new HashMap<>();
            long anterior = posterior;
            for (int numero = 0; numero < cantidad; numero++) {
                String prefijo = (auditar ? "auditoria." : "evento.") + numero + ".";
                long eventoId = Long.parseLong(respuesta.getCampo(prefijo + "eventoId"));
                if (eventoId <= anterior) {
                    throw new IllegalArgumentException("El orden de los eventos no es válido.");
                }
                anterior = eventoId;
                long fecha = Long.parseLong(respuesta.getCampo(prefijo + "fechaEpochMs"));
                String usuario = formatearUsuario(respuesta.getCampo(prefijo + "usuarioId"),
                        respuesta.getCampo(prefijo + Mensaje.CAMPO_NOMBRE_USUARIO));
                String accion = respuesta.getCampo(prefijo + "accion");
                RegistroBitacora registro;
                if (auditar) {
                    registro = new RegistroBitacora(eventoId, formatearFecha(fecha), usuario,
                            accion, "", "");
                    EstadoIntegridad integridad = EstadoIntegridad.valueOf(respuesta.getCampo(prefijo + "estado"));
                    if (integridad == EstadoIntegridad.SIN_AUDITAR) {
                        throw new IllegalArgumentException("El estado de auditoría no es válido.");
                    }
                    registro.aplicarResultadoAuditoria(integridad, respuesta.getCampo(prefijo + "detalle"));
                    detallesAuditoria.put(eventoId, respuesta.getCampo(prefijo + "detalle"));
                } else {
                    registro = new RegistroBitacora(eventoId, formatearFecha(fecha), usuario, accion,
                            respuesta.getCampo(prefijo + "resultado"), respuesta.getCampo(prefijo + "detalle"));
                }
                registros.add(registro);
            }
            if (anterior != ultimo) {
                throw new IllegalArgumentException("El último evento de la página no es válido.");
            }
            if (auditar) {
                for (int numero = 0; numero < registros.size(); numero++) {
                    RegistroBitacora nuevo = registros.get(numero);
                    RegistroBitacora existente = existentes.get(nuevo.getEventoId());
                    if (existente != null) {
                        existente.aplicarResultadoAuditoria(nuevo.getEstado(),
                                detallesAuditoria.get(nuevo.getEventoId()));
                        registros.set(numero, existente);
                    }
                }
            }
            mostrarRegistros(registros);
            while (cursores.size() > indice) {
                cursores.remove(cursores.size() - 1);
            }
            cursores.add(posterior);
            indicePagina = indice;
            ultimoEvento = ultimo;
            hayMas = siguiente;
            modoAuditoria = auditar;
            actualizarControles();
            estado.setText(auditar
                    ? "Auditoría de " + totalAuditados + " eventos. Alterados: " + totalCorrompidos
                            + ". En esta página: " + cantidad + "."
                    : "Eventos en esta página: " + cantidad + ".");
            if (auditar && anunciar) {
                if (totalCorrompidos > 0) {
                    Alertas.error(estado, "Auditoría completada: se detectaron " + totalCorrompidos
                            + " registros con integridad alterada. Revisa las páginas de resultados.");
                } else {
                    Alertas.informacion(estado, "Auditoría completada: " + totalAuditados + " eventos verificados.");
                }
            }
        } catch (IOException | RuntimeException excepcion) {
            Alertas.error(estado, auditar ? "No se pudo procesar el resultado de auditoría."
                    : "No se pudo consultar la bitácora.");
        }
    }

    private void actualizarControles() {
        botonAnterior.setDisable(indicePagina == 0);
        botonSiguiente.setDisable(!hayMas);
        pagina.setText("Página " + (indicePagina + 1));
    }

    @FXML
    private void cerrarSesion() {
        String mensaje = MENSAJE_SESION_CERRADA;
        if (dependenciasConfiguradas()) {
            try {
                Mensaje respuesta = conexion.enviar(crearPeticion(
                        TipoMensaje.CERRAR_SESION));
                if (!esRespuestaExitosa(respuesta)) {
                    mensaje = MENSAJE_CIERRE_SIN_CONFIRMAR;
                }
            } catch (IOException excepcion) {
                mensaje = MENSAJE_CIERRE_SIN_AVISO;
            }
        }

        token = null;
        tabla.getItems().clear();
        try {
            mostrarPantallaLogin(mensaje);
        } catch (IOException excepcion) {
            Alertas.error(estado, MENSAJE_LOGIN_NO_ABRE);
        }
    }

    private void mostrarPantallaLogin(String mensaje) throws IOException {
        FXMLLoader cargador = new FXMLLoader(
                AuditorControlador.class.getResource(RUTA_PANTALLA_LOGIN));
        Parent vista = cargador.load();

        LoginControlador controlador = cargador.getController();
        controlador.configurar(conexion, llavePublicaServidor);
        boolean cierreConfirmado = MENSAJE_SESION_CERRADA.equals(mensaje);
        if (cierreConfirmado) {
            controlador.mostrarEstado(mensaje);
        } else {
            controlador.mostrarAdvertencia(mensaje);
        }

        Stage ventana = (Stage) tabla.getScene().getWindow();
        ventana.setTitle(TITULO_LOGIN);
        ventana.setScene(new Scene(vista));
    }

    private boolean dependenciasConfiguradas() {
        return conexion != null && token != null && !token.isEmpty();
    }

    private Mensaje crearPeticion(TipoMensaje tipo) {
        Map<String, String> campos = new LinkedHashMap<>();
        campos.put(Mensaje.CAMPO_TOKEN, token);
        return new Mensaje(tipo, campos);
    }

    private static boolean esRespuestaExitosa(Mensaje respuesta) {
        return respuesta != null
                && respuesta.getTipo() == TipoMensaje.RESPUESTA_EXITOSA;
    }

    private int leerCantidad(Mensaje respuesta) {
        int cantidad = Integer.parseInt(respuesta.getCampo("cantidad"));
        if (cantidad < 0 || cantidad > 8) {
            throw new IllegalArgumentException(
                    "La cantidad de eventos debe estar entre cero y ocho.");
        }
        return cantidad;
    }

    private void mostrarError(Mensaje respuesta) {
        if (respuesta == null) {
            Alertas.error(estado, "El proxy no devolvió una respuesta.");
            return;
        }
        if (respuesta.getTipo() != TipoMensaje.RESPUESTA_ERROR) {
            Alertas.error(estado, "El servidor devolvió una respuesta inesperada.");
            return;
        }

        CodigoError codigo = respuesta.getCodigoError();
        switch (codigo) {
            case TOKEN_INVALIDO:
                Alertas.advertencia(estado, "La sesión venció. Inicia sesión de nuevo.");
                break;
            case PERMISO_DENEGADO:
                Alertas.error(estado, "Tu rol no permite consultar la bitácora.");
                break;
            case TIPO_NO_SOPORTADO:
                Alertas.advertencia(estado, "El servidor todavía no atiende esta operación.");
                break;
            default:
                Alertas.error(estado, "No se pudo completar la operación.");
                break;
        }
    }

    private static String formatearFecha(long fechaEpochMs) {
        return Instant.ofEpochMilli(fechaEpochMs)
                .atZone(ZoneId.systemDefault())
                .format(FORMATO_FECHA);
    }

    private static String formatearUsuario(String usuarioId, String nombreUsuario) {
        boolean sinUsuario = usuarioId == null || usuarioId.isEmpty();
        boolean tieneNombre = nombreUsuario != null && !nombreUsuario.isEmpty();
        String usuario = "Usuario " + usuarioId;
        if (sinUsuario) {
            usuario = "Sistema";
        } else if (tieneNombre) {
            usuario = nombreUsuario;
        }
        return usuario;
    }
}
