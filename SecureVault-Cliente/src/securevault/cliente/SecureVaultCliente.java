package securevault.cliente;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.red.ConexionSocket;
import securevault.cliente.seguridad.CargadorLlavePublicaServidor;
import securevault.cliente.vista.controlador.LoginControlador;

/**
 *
 * @author jdani
 */
public class SecureVaultCliente extends Application {
    
    @Override
    public void start(Stage primaryStage) throws IOException {
        FXMLLoader cargador = new FXMLLoader(
                SecureVaultCliente.class.getResource(
                        "/securevault/cliente/vista/fxml/PantallaLogin.fxml"));
        Parent vista = cargador.load();

        LoginControlador controlador = cargador.getController();
        try {
            String hostProxy = System.getProperty(
                    "securevault.proxy.host", "localhost").trim();
            int puertoProxy = Integer.parseInt(System.getProperty(
                    "securevault.proxy.port", "5000"));

            if (hostProxy.isEmpty()
                    || puertoProxy < 1
                    || puertoProxy > 65535) {
                throw new IllegalArgumentException(
                        "La dirección del proxy no es válida.");
            }

            PublicKey llavePublicaServidor =
                    CargadorLlavePublicaServidor.cargar();
            ConexionServidor conexion = new ConexionSocket(
                    hostProxy, puertoProxy, llavePublicaServidor);

            controlador.configurar(conexion, llavePublicaServidor);
            controlador.mostrarInstruccion("Listo para iniciar sesión.");
        } catch (IOException
                | GeneralSecurityException
                | IllegalArgumentException excepcion) {
            controlador.mostrarError(
                    "No se pudo preparar la conexión segura del cliente.");
        }

        primaryStage.setTitle("SecureVault - Inicio de sesión");
        primaryStage.setScene(new Scene(vista));
        primaryStage.show();
    }

    /**
     * @param args the command line arguments
     */
    public static void main(String[] args) {
        launch(args);
    }
    
}
