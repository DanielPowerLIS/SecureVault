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
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.stage.Stage;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.vista.controlador.LoginControlador;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;

/** Controla la consulta y auditoría de la bitácora de seguridad. */
public final class AuditorControlador {

    private static final DateTimeFormatter FORMATO_FECHA =
            DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss");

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
    }

    public void mostrarRegistros(List<RegistroBitacora> registros) {
        tabla.setItems(FXCollections.observableArrayList(registros));
    }

    public void mostrarEstado(String mensaje) {
        estado.setText(Objects.requireNonNull(mensaje));
    }

    @FXML
    private void initialize() {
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
        if (!dependenciasConfiguradas()) {
            mostrarEstado("La conexión o la sesión no está configurada.");
            return;
        }

        try {
            Mensaje respuesta = conexion.enviar(crearPeticion(
                    TipoMensaje.CONSULTAR_BITACORA));
            if (!esRespuestaExitosa(respuesta)) {
                mostrarError(respuesta);
                return;
            }

            int cantidad = leerCantidad(respuesta);
            List<RegistroBitacora> registros = new ArrayList<>();
            for (int indice = 0; indice < cantidad; indice++) {
                String prefijo = "evento." + indice + ".";
                long eventoId = Long.parseLong(
                        respuesta.getCampo(prefijo + "eventoId"));
                long fechaEpochMs = Long.parseLong(
                        respuesta.getCampo(prefijo + "fechaEpochMs"));
                String usuarioId = respuesta.getCampo(prefijo + "usuarioId");

                registros.add(new RegistroBitacora(
                        eventoId,
                        formatearFecha(fechaEpochMs),
                        formatearUsuario(usuarioId),
                        respuesta.getCampo(prefijo + "accion"),
                        respuesta.getCampo(prefijo + "resultado"),
                        respuesta.getCampo(prefijo + "detalle")));
            }

            mostrarRegistros(registros);
            mostrarEstado("Eventos consultados: " + cantidad);
        } catch (IOException | RuntimeException excepcion) {
            mostrarEstado("No se pudo consultar la bitácora.");
        }
    }

    @FXML
    private void auditarIntegridad() {
        if (!dependenciasConfiguradas()) {
            mostrarEstado("La conexión o la sesión no está configurada.");
            return;
        }

        try {
            Mensaje respuesta = conexion.enviar(crearPeticion(
                    TipoMensaje.EJECUTAR_AUDITORIA));
            if (!esRespuestaExitosa(respuesta)) {
                mostrarError(respuesta);
                return;
            }

            Map<Long, RegistroBitacora> registrosExistentes =
                    new HashMap<>();
            for (RegistroBitacora registro : tabla.getItems()) {
                registrosExistentes.put(registro.getEventoId(), registro);
            }

            int cantidad = leerCantidad(respuesta);
            List<RegistroBitacora> auditados = new ArrayList<>();
            for (int indice = 0; indice < cantidad; indice++) {
                String prefijo = "auditoria." + indice + ".";
                long eventoId = Long.parseLong(
                        respuesta.getCampo(prefijo + "eventoId"));
                long fechaEpochMs = Long.parseLong(
                        respuesta.getCampo(prefijo + "fechaEpochMs"));
                String usuarioId = respuesta.getCampo(prefijo + "usuarioId");
                String accion = respuesta.getCampo(prefijo + "accion");
                EstadoIntegridad estadoIntegridad = EstadoIntegridad.valueOf(
                        respuesta.getCampo(prefijo + "estado"));
                String detalleAuditoria =
                        respuesta.getCampo(prefijo + "detalle");

                RegistroBitacora registro = registrosExistentes.get(eventoId);
                if (registro == null) {
                    registro = new RegistroBitacora(
                            eventoId,
                            formatearFecha(fechaEpochMs),
                            formatearUsuario(usuarioId),
                            accion,
                            "",
                            "");
                }
                registro.aplicarResultadoAuditoria(
                        estadoIntegridad, detalleAuditoria);
                auditados.add(registro);
            }

            mostrarRegistros(auditados);
            mostrarEstado("Auditoría completada: " + cantidad + " eventos.");
        } catch (IOException | RuntimeException excepcion) {
            mostrarEstado("No se pudo procesar el resultado de auditoría.");
        }
    }

    /** Revoca el token en el servidor y regresa a la pantalla de inicio de sesión. */
    @FXML
    private void cerrarSesion() {
        String mensaje = "Sesión cerrada.";
        if (dependenciasConfiguradas()) {
            try {
                Mensaje respuesta = conexion.enviar(crearPeticion(
                        TipoMensaje.CERRAR_SESION));
                if (!esRespuestaExitosa(respuesta)) {
                    mensaje = "La sesión se cerró en este equipo, "
                            + "pero el servidor no confirmó la revocación.";
                }
            } catch (IOException excepcion) {
                mensaje = "La sesión se cerró en este equipo, "
                        + "pero no se pudo avisar al servidor.";
            }
        }

        token = null;
        tabla.getItems().clear();
        try {
            mostrarPantallaLogin(mensaje);
        } catch (IOException excepcion) {
            mostrarEstado("No se pudo abrir el inicio de sesión.");
        }
    }

    private void mostrarPantallaLogin(String mensaje) throws IOException {
        FXMLLoader cargador = new FXMLLoader(
                AuditorControlador.class.getResource(
                        "/securevault/cliente/vista/fxml/PantallaLogin.fxml"));
        Parent vista = cargador.load();

        LoginControlador controlador = cargador.getController();
        controlador.configurar(conexion, llavePublicaServidor);
        controlador.mostrarEstado(mensaje);

        Stage ventana = (Stage) tabla.getScene().getWindow();
        ventana.setTitle("SecureVault - Inicio de sesión");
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
        if (cantidad < 0) {
            throw new IllegalArgumentException(
                    "La cantidad de eventos no puede ser negativa.");
        }
        return cantidad;
    }

    private void mostrarError(Mensaje respuesta) {
        if (respuesta == null) {
            mostrarEstado("El proxy no devolvió una respuesta.");
            return;
        }
        if (respuesta.getTipo() != TipoMensaje.RESPUESTA_ERROR) {
            mostrarEstado("El servidor devolvió una respuesta inesperada.");
            return;
        }

        CodigoError codigo = respuesta.getCodigoError();
        switch (codigo) {
            case TOKEN_INVALIDO:
                mostrarEstado("La sesión venció. Inicia sesión de nuevo.");
                break;
            case PERMISO_DENEGADO:
                mostrarEstado("Tu rol no permite consultar la bitácora.");
                break;
            case TIPO_NO_SOPORTADO:
                mostrarEstado("El servidor todavía no atiende esta operación.");
                break;
            default:
                mostrarEstado("No se pudo completar la operación.");
                break;
        }
    }

    private static String formatearFecha(long fechaEpochMs) {
        return Instant.ofEpochMilli(fechaEpochMs)
                .atZone(ZoneId.systemDefault())
                .format(FORMATO_FECHA);
    }

    private static String formatearUsuario(String usuarioId) {
        if (usuarioId == null || usuarioId.isEmpty()) {
            return "Sistema";
        }
        return "Usuario " + usuarioId;
    }
}
