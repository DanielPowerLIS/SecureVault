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
import javafx.scene.control.TextFormatter;
import javafx.stage.Stage;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.vista.Alertas;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.SolicitudLoginSegura;
import securevault.comun.protocolo.TipoMensaje;

/** Controla la primera etapa visual del inicio de sesión. */
public final class LoginControlador {

    /** Igual al tamaño de usuarios.nombre_usuario en MySQL. */
    private static final int MAX_USUARIO = 80;
    private static final int MAX_CONTRASENA = 128;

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
        Alertas.informacion(estado, mensaje);
    }

    /** Impide escribir más caracteres de los permitidos en cada campo. */
    @FXML
    private void initialize() {
        campoUsuario.setTextFormatter(limitarLongitud(MAX_USUARIO));
        campoContrasena.setTextFormatter(limitarLongitud(MAX_CONTRASENA));
    }

    public void mostrarAdvertencia(String mensaje) {
        Alertas.advertencia(estado, mensaje);
    }

    public void mostrarError(String mensaje) {
        Alertas.error(estado, mensaje);
    }

    public void mostrarInstruccion(String mensaje) {
        estado.setText(mensaje);
    }

    @FXML
    private void iniciarSesion() {
        if (conexion == null || llavePublicaServidor == null) {
            Alertas.error(estado, "La conexión y la llave pública todavía no están configuradas.");
            return;
        }

        String nombreUsuario = campoUsuario.getText();
        if (nombreUsuario == null || nombreUsuario.trim().isEmpty()) {
            avisar("Escribe tu nombre de usuario.");
            return;
        }
        if (campoContrasena.getText().isEmpty()) {
            avisar("Escribe tu contraseña.");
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
                if (respuesta != null && CodigoError.ERROR_INTERNO.name().equals(
                        respuesta.getCampo(Mensaje.CAMPO_CODIGO_ERROR))) {
                    Alertas.error(estado, describirError(respuesta));
                } else {
                    avisar(describirError(respuesta));
                }
                return;
            }

            String desafioId =
                    respuesta.getCampo(Mensaje.CAMPO_DESAFIO_MFA_ID);
            String expiraTexto =
                    respuesta.getCampo(Mensaje.CAMPO_EXPIRA_EN_MS);
            if (desafioId == null || expiraTexto == null) {
                Alertas.error(estado, "El servidor no devolvió los datos del desafío MFA.");
                return;
            }

            long expiraEnMs;
            try {
                expiraEnMs = Long.parseLong(expiraTexto);
            } catch (NumberFormatException excepcion) {
                Alertas.error(estado, "La respuesta del servidor no es válida.");
                return;
            }

            mostrarPantallaMfa(desafioId, expiraEnMs);
        } catch (ExcepcionCifrado | IOException excepcion) {
            Alertas.error(estado, "No se pudo conectar con el servidor. Revisa que el "
                    + "proxy y el servidor estén encendidos.");
        } finally {
            Arrays.fill(contrasena, '\0');
            campoContrasena.clear();
        }
    }

    /** Muestra el aviso en un diálogo asociado a la ventana del login. */
    private void avisar(String mensaje) {
        Alertas.advertencia(estado, mensaje);
    }

    /** Traduce el código de error del servidor a un mensaje para el usuario. */
    private static String describirError(Mensaje respuesta) {
        String codigo = respuesta == null
                ? null
                : respuesta.getCampo(Mensaje.CAMPO_CODIGO_ERROR);
        String mensaje = "No fue posible iniciar sesión. Inténtalo de nuevo.";
        if (CodigoError.AUTENTICACION_INVALIDA.name().equals(codigo)) {
            mensaje = "Usuario o contraseña incorrectos.";
        } else if (CodigoError.ERROR_INTERNO.name().equals(codigo)) {
            mensaje = "El servidor no pudo atender la solicitud ni enviar "
                    + "el código de verificación. Inténtalo más tarde.";
        }
        return mensaje;
    }

    /** Rechaza los cambios que dejen el campo con más caracteres que el máximo. */
    private static TextFormatter<String> limitarLongitud(int maximo) {
        return new TextFormatter<>(cambio ->
                cambio.getControlNewText().length() <= maximo ? cambio : null);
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
