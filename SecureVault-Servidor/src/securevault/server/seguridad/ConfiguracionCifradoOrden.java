package securevault.server.seguridad;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import securevault.comun.cifrado.CifradorAesGcm;

/**
 *
 * @author adair
 */
public final class ConfiguracionCifradoOrden {

    public static final String PROPIEDAD_RUTA_LLAVE =
            "securevault.ordenes.key.path";

    private ConfiguracionCifradoOrden() {
    }

    public static CifradorDatosOrden cargarCifrador() throws IOException {
        String rutaConfigurada = System.getProperty(PROPIEDAD_RUTA_LLAVE);
        if (rutaConfigurada == null || rutaConfigurada.trim().isEmpty()) {
            throw new IOException(
                    "No se indicó la ruta de la llave AES de las órdenes.");
        }

        final Path archivoLlave;
        try {
            archivoLlave = Paths.get(rutaConfigurada).toAbsolutePath().normalize();
        } catch (InvalidPathException excepcion) {
            throw new IOException(
                    "La ruta de la llave AES de las órdenes no es válida.",
                    excepcion);
        }

        if (!Files.isRegularFile(archivoLlave)) {
            throw new IOException(
                    "No se encontró el archivo de la llave AES de las órdenes.");
        }

        byte[] llaveAlmacenamiento = leerLlave(archivoLlave);
        try {
            return new CifradorDatosOrden(llaveAlmacenamiento);
        } finally {
            Arrays.fill(llaveAlmacenamiento, (byte) 0);
        }
    }

    private static byte[] leerLlave(Path archivoLlave) throws IOException {
        byte[] llaveAlmacenamiento =
                new byte[CifradorAesGcm.TAMANO_LLAVE_BYTES];
        boolean lecturaCompleta = false;

        try {
            try (InputStream entrada = Files.newInputStream(archivoLlave)) {
                int bytesLeidos = 0;
                while (bytesLeidos < llaveAlmacenamiento.length) {
                    int cantidadLeida = entrada.read(llaveAlmacenamiento,
                            bytesLeidos, llaveAlmacenamiento.length - bytesLeidos);
                    if (cantidadLeida < 0) {
                        throw new IOException(
                                "El archivo de la llave AES debe contener exactamente 32 bytes.");
                    }
                    bytesLeidos += cantidadLeida;
                }

                if (entrada.read() != -1) {
                    throw new IOException(
                            "El archivo de la llave AES debe contener exactamente 32 bytes.");
                }
            }

            lecturaCompleta = true;
            return llaveAlmacenamiento;
        } finally {
            if (!lecturaCompleta) {
                Arrays.fill(llaveAlmacenamiento, (byte) 0);
            }
        }
    }
}
