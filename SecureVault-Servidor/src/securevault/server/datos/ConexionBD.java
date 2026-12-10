/**
 *
 * @author daniel
 */
package securevault.server.datos;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Properties;





public class ConexionBD {
    private final String url;
    private final String usuario;
    private final String contrasena;

    private ConexionBD(String url, String usuario, String contrasena) {
        this.url = url;
        this.usuario = usuario;
        this.contrasena = contrasena;
    }

    public static ConexionBD cargarDesdeArchivo() throws IOException {
        Path archivo = localizarArchivoConfiguracion();

        Properties propiedades = new Properties();

        try (Reader lector = Files.newBufferedReader(
                archivo, StandardCharsets.UTF_8)) {
            propiedades.load(lector);
        }

        String url = propiedades.getProperty("db.url");
        String usuario = propiedades.getProperty("db.user");
        String contrasena = propiedades.getProperty("db.password");

        if (estaVacio(url) || estaVacio(usuario) || estaVacio(contrasena)) {
            throw new IOException(
                    "Falta db.url, db.user o db.password en: " + archivo);
        }

        return new ConexionBD(url, usuario, contrasena);
    }

    private static Path localizarArchivoConfiguracion() throws IOException {
    String rutaConfigurada =
            System.getProperty("securevault.db.config");

        if (rutaConfigurada != null && !rutaConfigurada.trim().isEmpty()) {
            return Paths.get(rutaConfigurada)
                    .toAbsolutePath()
                    .normalize();
        }

        Path directorioActual = Paths.get(
                System.getProperty("user.dir"))
                .toAbsolutePath()
                .normalize();

        Path enDirectorioActual =
                directorioActual.resolve("db.properties");

        if (Files.isRegularFile(enDirectorioActual)) {
            return enDirectorioActual;
        }

        Path directorioPadre = directorioActual.getParent();

        if (directorioPadre != null) {
            Path enDirectorioPadre =
                    directorioPadre.resolve("db.properties");

            if (Files.isRegularFile(enDirectorioPadre)) {
                return enDirectorioPadre;
            }
        }

        throw new IOException(
                "No se encontró db.properties en "
                + directorioActual
                + " ni en su carpeta padre.");
    }

    public Connection abrir() throws SQLException {
        return DriverManager.getConnection(url, usuario, contrasena);
    }

    private static boolean estaVacio(String valor) {
        return valor == null || valor.trim().isEmpty();
    }
}
