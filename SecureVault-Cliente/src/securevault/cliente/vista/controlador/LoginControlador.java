package securevault.cliente.vista.controlador;

import java.io.IOException;
import java.security.PublicKey;
import java.util.Objects;
import java.util.Arrays;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.stage.Stage;
import securevault.cliente.red.ConexionServidor;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.SolicitudLoginSegura;
import securevault.comun.protocolo.TipoMensaje;

/** Controla la primera etapa visual del inicio de sesión. */
public final class LoginControlador {

    @FXML
    private TextField campoUsuario;

    @FXML
    private PasswordField campoContrasena;

    @FXML
    private Label estado;

    private final SolicitudLoginSegura solicitudLogin =
            new SolicitudLoginSegura();

    private ConexionServidor conexion;
    private PublicKey llavePublicaServidor;

    /** Configura dependencias cuando estén disponibles en el arranque. */
    public void configurar(
            ConexionServidor conexion,
            PublicKey llavePublicaServidor) {
        this.conexion = Objects.requireNonNull(conexion);
        this.llavePublicaServidor =
                Objects.requireNonNull(llavePublicaServidor);
    }

    public void mostrarEstado(String mensaje) {
        estado.setText(mensaje);
    }

    @FXML
    private void iniciarSesion() {
        if (conexion == null || llavePublicaServidor == null) {
            estado.setText(
                    "La conexión y la llave pública todavía no están configuradas.");
            return;
        }

        String nombreUsuario = campoUsuario.getText();
        if (nombreUsuario == null || nombreUsuario.trim().isEmpty()) {
            estado.setText("Escribe tu nombre de usuario.");
            return;
        }

        char[] contrasena = campoContrasena.getText().toCharArray();
        try {
            Mensaje peticion = solicitudLogin.crear(
                    nombreUsuario,
                    contrasena,
                    llavePublicaServidor);
            Mensaje respuesta = conexion.enviar(peticion);

            if (respuesta == null
                    || respuesta.getTipo() != TipoMensaje.RESPUESTA_EXITOSA) {
                estado.setText(
                        "No fue posible iniciar sesión. Revisa tus datos e inténtalo de nuevo.");
                return;
            }

            String desafioId =
                    respuesta.getCampo(Mensaje.CAMPO_DESAFIO_MFA_ID);
            String expiraTexto =
                    respuesta.getCampo(Mensaje.CAMPO_EXPIRA_EN_MS);
            if (desafioId == null || expiraTexto == null) {
                estado.setText(
                        "El servidor no devolvió los datos del desafío MFA.");
                return;
            }

            long expiraEnMs;
            try {
                expiraEnMs = Long.parseLong(expiraTexto);
            } catch (NumberFormatException excepcion) {
                estado.setText("La respuesta del servidor no es válida.");
                return;
            }

            mostrarPantallaMfa(desafioId, expiraEnMs);
        } catch (ExcepcionCifrado | IOException excepcion) {
            estado.setText(
                    "No se pudo completar el inicio de sesión.");
        } finally {
            Arrays.fill(contrasena, '\0');
            campoContrasena.clear();
        }
    }

    private void mostrarPantallaMfa(String desafioId, long expiraEnMs)
            throws IOException {
        FXMLLoader cargador = new FXMLLoader(
                LoginControlador.class.getResource(
                        "/securevault/cliente/vista/fxml/PantallaVerificacionMfa.fxml"));
        Parent vista = cargador.load();

        VerificacionMfaControlador controlador = cargador.getController();
        controlador.configurar(
                conexion,
                llavePublicaServidor,
                desafioId,
                expiraEnMs);

        Stage ventana = (Stage) campoUsuario.getScene().getWindow();
        ventana.setTitle("SecureVault - Verificación MFA");
        ventana.setScene(new Scene(vista));
    }
}
