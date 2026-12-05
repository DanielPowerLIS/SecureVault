package securevault.server.seguridad;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Properties;

/** Carga desde un archivo externo la llave para firmar tokens HMAC. */
public final class ConfiguracionHmac {

    private static final String PROPIEDAD_LLAVE = "token.hmac.key";
    private static final int TAMANO_MINIMO_LLAVE_BYTES = 32;

    private ConfiguracionHmac() {
    }

    /**
     * Lee la llave Base64 desde la ruta indicada por
     * {@code -Dsecurevault.crypto.config}.
     *
     * @return llave HMAC decodificada; quien la recibe debe protegerla en memoria
     * @throws IOException si la ruta, el archivo o la llave no son válidos
     */
    public static byte[] cargarLlaveHmac() throws IOException {
        String ruta = System.getProperty("securevault.crypto.config");
        if (ruta == null || ruta.trim().isEmpty()) {
            throw new IOException(
                    "No está configurada la ruta del archivo criptográfico.");
        }

        Path archivo = Paths.get(ruta).toAbsolutePath().normalize();
        if (!Files.isRegularFile(archivo)) {
            throw new IOException(
                    "No se encontró el archivo criptográfico del servidor.");
        }

        Properties propiedades = new Properties();
        try (Reader lector = Files.newBufferedReader(
                archivo, StandardCharsets.UTF_8)) {
            propiedades.load(lector);
        } catch (IOException excepcion) {
            throw new IOException(
                    "No se pudo leer la configuración criptográfica.",
                    excepcion);
        }

        String valor = propiedades.getProperty(PROPIEDAD_LLAVE);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IOException(
                    "Falta la llave HMAC en la configuración del servidor.");
        }

        final byte[] llave;
        try {
            llave = Base64.getDecoder().decode(valor.trim());
        } catch (IllegalArgumentException excepcion) {
            throw new IOException(
                    "La llave HMAC configurada no tiene un formato válido.",
                    excepcion);
        }

        if (llave.length < TAMANO_MINIMO_LLAVE_BYTES) {
            java.util.Arrays.fill(llave, (byte) 0);
            throw new IOException(
                    "La llave HMAC configurada no cumple el tamaño mínimo.");
        }

        return llave;
    }
}
