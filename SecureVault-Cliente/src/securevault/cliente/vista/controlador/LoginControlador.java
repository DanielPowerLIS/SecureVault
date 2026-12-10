package securevault.cliente.vista.controlador;

import java.io.IOException;
import java.security.PublicKey;
import java.util.Objects;
import java.util.Arrays;
import java.util.function.UnaryOperator;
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
    /** Tope del campo; la base guarda el hash, no la contraseña. */
    private static final int MAX_CONTRASENIA = 128;

    private static final String RUTA_PANTALLA_MFA =
            "/securevault/cliente/vista/fxml/PantallaVerificacionMfa.fxml";
    private static final String TITULO_MFA = "SecureVault - Verificación MFA";

    private static final String MENSAJE_SIN_CONFIGURAR =
            "La conexión y la llave pública todavía no están configuradas.";
    private static final String MENSAJE_FALTA_USUARIO =
            "Escribe tu nombre de usuario.";
    private static final String MENSAJE_FALTA_CONTRASENIA =
            "Escribe tu contraseña.";
    private static final String MENSAJE_SIN_DESAFIO =
            "El servidor no devolvió los datos del desafío MFA.";
    private static final String MENSAJE_RESPUESTA_INVALIDA =
            "La respuesta del servidor no es válida.";
    private static final String MENSAJE_SIN_CONEXION =
            "No se pudo conectar con el servidor. Revisa que el "
            + "proxy y el servidor estén encendidos.";
    private static final String MENSAJE_FALLA_INICIO =
            "No fue posible iniciar sesión. Inténtalo de nuevo.";
    private static final String MENSAJE_CREDENCIALES_INCORRECTAS =
            "Usuario o contraseña incorrectos.";
    private static final String MENSAJE_ERROR_SERVIDOR =
            "El servidor no pudo atender la solicitud ni enviar "
            + "el código de verificación. Inténtalo más tarde.";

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
        campoContrasena.setTextFormatter(limitarLongitud(MAX_CONTRASENIA));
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
            Alertas.error(estado, MENSAJE_SIN_CONFIGURAR);
            return;
        }

        String nombreUsuario = campoUsuario.getText();
        if (nombreUsuario == null || nombreUsuario.trim().isEmpty()) {
            avisar(MENSAJE_FALTA_USUARIO);
            return;
        }
        if (campoContrasena.getText().isEmpty()) {
            avisar(MENSAJE_FALTA_CONTRASENIA);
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
                Alertas.error(estado, MENSAJE_SIN_DESAFIO);
                return;
            }

            long expiraEnMs;
            try {
                expiraEnMs = Long.parseLong(expiraTexto);
            } catch (NumberFormatException excepcion) {
                Alertas.error(estado, MENSAJE_RESPUESTA_INVALIDA);
                return;
            }

            mostrarPantallaMfa(desafioId, expiraEnMs);
        } catch (ExcepcionCifrado | IOException excepcion) {
            Alertas.error(estado, MENSAJE_SIN_CONEXION);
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
        String codigo = null;
        if (respuesta != null) {
            codigo = respuesta.getCampo(Mensaje.CAMPO_CODIGO_ERROR);
        }
        String mensaje = MENSAJE_FALLA_INICIO;
        if (CodigoError.AUTENTICACION_INVALIDA.name().equals(codigo)) {
            mensaje = MENSAJE_CREDENCIALES_INCORRECTAS;
        } else if (CodigoError.ERROR_INTERNO.name().equals(codigo)) {
            mensaje = MENSAJE_ERROR_SERVIDOR;
        }
        return mensaje;
    }

    /** Crea el formateador que limita el campo al máximo de caracteres. */
    private static TextFormatter<String> limitarLongitud(int maximo) {
        UnaryOperator<TextFormatter.Change> filtro =
                cambio -> aceptarSiCabe(cambio, maximo);
        return new TextFormatter<>(filtro);
    }

    /** Devuelve el cambio si el texto cabe en el máximo, o null para descartarlo. */
    private static TextFormatter.Change aceptarSiCabe(
            TextFormatter.Change cambio, int maximo) {
        boolean cabe = cambio.getControlNewText().length() <= maximo;
        TextFormatter.Change aceptado = null;
        if (cabe) {
            aceptado = cambio;
        }
        return aceptado;
    }

    private void mostrarPantallaMfa(String desafioId, long expiraEnMs)
            throws IOException {
        FXMLLoader cargador = new FXMLLoader(
                LoginControlador.class.getResource(RUTA_PANTALLA_MFA));
        Parent vista = cargador.load();

        VerificacionMfaControlador controlador = cargador.getController();
        controlador.configurar(
                conexion,
                llavePublicaServidor,
                desafioId,
                expiraEnMs);

        Stage ventana = (Stage) campoUsuario.getScene().getWindow();
        ventana.setTitle(TITULO_MFA);
        ventana.setScene(new Scene(vista));
    }
}
