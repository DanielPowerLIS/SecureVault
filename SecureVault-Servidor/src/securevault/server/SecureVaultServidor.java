package securevault.server;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import securevault.comun.seguridad.ConfiguracionTls;
import securevault.server.datos.ConexionBD;
import securevault.server.datos.TokenRevocadoRepository;
import securevault.server.datos.UsuarioRepository;
import securevault.server.red.DespachadorMensajes;
import securevault.server.red.ServidorCentral;

public class SecureVaultServidor {

    public static final int PUERTO = 5050;

    private static final Logger REGISTRO =
            Logger.getLogger(SecureVaultServidor.class.getName());

    public static void main(String[] args) {
        final SSLContext contextoTls;
        try {
            contextoTls = ConfiguracionTls.crearContextoServidor();
        } catch (IOException | GeneralSecurityException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo preparar TLS para el servidor central.",
                    excepcion);
            return;
        }

        final ConexionBD conexionBD;

        try {
            conexionBD = ConexionBD.cargarDesdeArchivo();
        } catch (IOException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo cargar la configuración JDBC.",
                    excepcion);
            return;
        }

        try (Connection conexion = conexionBD.abrir()) {
            if (!conexion.isValid(3)) {
                throw new SQLException("La conexión JDBC no es válida.");
            }
        } catch (SQLException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "No se pudo conectar a MySQL.",
                    excepcion);
            return;
        }

        UsuarioRepository usuarios =
                new UsuarioRepository(conexionBD);

        TokenRevocadoRepository tokensRevocados =
                new TokenRevocadoRepository(conexionBD);

        DespachadorMensajes despachador =
                new DespachadorMensajes();

        /*
         * Cuando existan los manejadores, se registrarán aquí.
         * Cada manejador recibirá el repositorio que necesite.
         *
         * Ejemplo conceptual:
         * despachador.registrar(TipoMensaje.INICIAR_SESION,
         *         new ManejadorInicioSesion(usuarios));
         */

        ServidorCentral servidor =
                new ServidorCentral(PUERTO, despachador, contextoTls);

        try {
            servidor.iniciar();
        } catch (IOException excepcion) {
            REGISTRO.log(
                    Level.SEVERE,
                    "El servidor central no pudo abrir el puerto "
                    + "o dejó de aceptar conexiones.",
                    excepcion);
        }
    }
}
