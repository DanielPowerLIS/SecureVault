package securevault.cliente.vista.controlador;

import java.io.IOException;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Objects;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.stage.Stage;
import securevault.cliente.auditor.AuditorControlador;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.vista.Alertas;
import securevault.cliente.operador.OperadorControlador;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.SolicitudVerificacionMfaSegura;
import securevault.comun.protocolo.TipoMensaje;

/**
 *
 * @author adair
 */
public final class VerificacionMfaControlador {

    private static final int DIGITOS_CODIGO = 6;

    private static final String RUTA_PANTALLA_LOGIN =
            "/securevault/cliente/vista/fxml/PantallaLogin.fxml";
    private static final String TITULO_LOGIN = "SecureVault - Inicio de sesión";
    private static final String MENSAJE_LOGIN_NO_ABRE =
            "No se pudo abrir el inicio de sesión.";

    @FXML
    private TextField campoCodigo;

    @FXML
    private Label estado;

    private final SolicitudVerificacionMfaSegura solicitudMfa =
            new SolicitudVerificacionMfaSegura();

    private ConexionServidor conexion;
    private PublicKey llavePublicaServidor;
    private String desafioId;
    private long expiraEnMs;
    private Mensaje respuestaSesion;

    public void configurar(
            ConexionServidor conexion,
            PublicKey llavePublicaServidor,
            String desafioId,
            long expiraEnMs) {
        this.conexion = Objects.requireNonNull(conexion);
        this.llavePublicaServidor =
                Objects.requireNonNull(llavePublicaServidor);
        this.desafioId = Objects.requireNonNull(desafioId);
        this.expiraEnMs = expiraEnMs;
    }

    @FXML
    private void agregarDigito(ActionEvent evento) {
        if (campoCodigo.getText().length() >= DIGITOS_CODIGO) {
            return;
        }

        Button boton = (Button) evento.getSource();
        String texto = boton.getText();
        if (texto.length() == 1 && texto.charAt(0) >= '0'
                && texto.charAt(0) <= '9') {
            campoCodigo.appendText(texto);
        }
    }

    @FXML
    private void borrarUltimo() {
        String codigo = campoCodigo.getText();
        if (!codigo.isEmpty()) {
            campoCodigo.setText(codigo.substring(0, codigo.length() - 1));
        }
    }

    @FXML
    private void limpiarCodigo() {
        campoCodigo.clear();
        estado.setText("");
    }

    @FXML
    private void verificarCodigo() {
        if (conexion == null || llavePublicaServidor == null
                || desafioId == null) {
            Alertas.error(estado,
                    "La conexión y el desafío todavía no están configurados.");
            return;
        }
        if (System.currentTimeMillis() >= expiraEnMs) {
            Alertas.advertencia(estado,
                    "El código venció. Inicia sesión de nuevo para solicitar otro.");
            return;
        }
        if (campoCodigo.getText().length() != DIGITOS_CODIGO) {
            Alertas.advertencia(estado, "Ingresa los seis dígitos del código.");
            return;
        }

        char[] codigo = campoCodigo.getText().toCharArray();
        try {
            Mensaje peticion = solicitudMfa.crear(
                    desafioId,
                    codigo,
                    llavePublicaServidor);
            Mensaje respuesta = conexion.enviar(peticion);

            if (respuesta == null
                    || respuesta.getTipo() != TipoMensaje.RESPUESTA_EXITOSA
                    || respuesta.getCampo(Mensaje.CAMPO_TOKEN) == null) {
                Alertas.advertencia(estado,
                        "No se pudo verificar el código. Inténtalo de nuevo.");
                return;
            }

            respuestaSesion = respuesta;
            estado.setText("");

            String rolCodigo =
                    respuesta.getCampo(Mensaje.CAMPO_ROL_CODIGO);
            if ("AUDITOR".equals(rolCodigo)) {
                try {
                    mostrarPantallaAuditor(respuesta);
                } catch (IOException excepcion) {
                    Alertas.error(estado,
                            "Sesión iniciada, pero no se pudo abrir la auditoría.");
                }
            } else if ("OPERADOR".equals(rolCodigo)) {
                try {
                    mostrarPantallaOperador(respuesta);
                } catch (IOException excepcion) {
                    Alertas.error(estado,
                            "Sesión iniciada, pero no se pudo abrir el panel del operador.");
                }
            } else if ("AUTORIZADOR".equals(rolCodigo)) {
                try {
                    mostrarPantallaAutorizador(respuesta);
                } catch (IOException excepcion) {
                    Alertas.error(estado, "Sesión iniciada, pero no se pudo abrir el panel del autorizador.");
                }
            }
        } catch (IllegalArgumentException excepcion) {
            Alertas.error(estado, "El servidor devolvió datos de sesión incompletos o inválidos.");
        } catch (ExcepcionCifrado | IOException excepcion) {
            Alertas.error(estado,
                    "No se pudo completar la verificación.");
        } finally {
            Arrays.fill(codigo, '\0');
            campoCodigo.clear();
        }
    }

    /** Descarta el código escrito y regresa al inicio de sesión para pedir uno nuevo. */
    @FXML
    private void regresarAlLogin() {
        campoCodigo.clear();
        try {
            FXMLLoader cargador = new FXMLLoader(
                    VerificacionMfaControlador.class.getResource(RUTA_PANTALLA_LOGIN));
            Parent vista = cargador.load();

            LoginControlador controlador = cargador.getController();
            controlador.configurar(conexion, llavePublicaServidor);

            Stage ventana = (Stage) campoCodigo.getScene().getWindow();
            ventana.setTitle(TITULO_LOGIN);
            ventana.setScene(new Scene(vista));
        } catch (IOException excepcion) {
            Alertas.error(estado, MENSAJE_LOGIN_NO_ABRE);
        }
    }

    public Mensaje getRespuestaSesion() {
        return respuestaSesion;
    }

    private void mostrarPantallaOperador(Mensaje respuesta)
            throws IOException {
        SesionUsuario sesion = SesionUsuario.desdeRespuestaMfa(respuesta);
        FXMLLoader cargador = new FXMLLoader(
                VerificacionMfaControlador.class.getResource(
                        "/securevault/cliente/operador/PantallaOperador.fxml"));
        Parent vista = cargador.load();

        OperadorControlador controlador = cargador.getController();
        controlador.configurar(conexion, llavePublicaServidor, sesion);

        Stage ventana = (Stage) campoCodigo.getScene().getWindow();
        ventana.setScene(new Scene(vista));
        ventana.setTitle("SecureVault - Operador");
    }

    private void mostrarPantallaAutorizador(Mensaje respuesta) throws IOException {
        SesionUsuario sesion = SesionUsuario.desdeRespuestaMfa(respuesta);
        FXMLLoader cargador = new FXMLLoader(VerificacionMfaControlador.class.getResource(
                "/securevault/cliente/vista/fxml/PantallaAutorizador.fxml"));
        Parent vista = cargador.load();
        PantallaAutorizadorControlador controlador = cargador.getController();
        controlador.configurar(conexion, llavePublicaServidor, sesion);
        Stage ventana = (Stage) campoCodigo.getScene().getWindow();
        ventana.setScene(new Scene(vista));
        ventana.setTitle("SecureVault - Autorizador");
        ventana.sizeToScene();
        controlador.configurarVentana(ventana);
        controlador.iniciarConsulta();
    }

    private void mostrarPantallaAuditor(Mensaje respuesta)
            throws IOException {
        FXMLLoader cargador = new FXMLLoader(
                VerificacionMfaControlador.class.getResource(
                        "/securevault/cliente/auditor/PantallaAuditor.fxml"));
        Parent vista = cargador.load();

        AuditorControlador controlador = cargador.getController();
        controlador.configurar(
                conexion,
                llavePublicaServidor,
                respuesta.getCampo(Mensaje.CAMPO_TOKEN));

        Stage ventana = (Stage) campoCodigo.getScene().getWindow();
        ventana.setTitle("SecureVault - Auditoría de seguridad");
        ventana.setScene(new Scene(vista));
    }
}
