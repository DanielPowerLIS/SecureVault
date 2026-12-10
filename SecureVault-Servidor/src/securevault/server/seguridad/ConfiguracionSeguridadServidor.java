/**
 *
 * @author daniel
 */
package securevault.server.seguridad;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.interfaces.RSAKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Properties;
import securevault.comun.cifrado.CifradorAesGcm;

 public final class ConfiguracionSeguridadServidor implements AutoCloseable {

    public static final String PROPIEDAD_RUTA = "securevault.auth.config";
    public static final String PROPIEDAD_RUTA_LLAVE_ORDENES =
            "securevault.ordenes.key.path";

    private static final String PROPIEDAD_LLAVE_PRIVADA_RSA =
            "server.rsa.private.key.path";
    private static final String PROPIEDAD_LLAVE_TOKEN = "token.hmac.key.base64";
    private static final String PROPIEDAD_LLAVE_MFA = "mfa.hmac.key.base64";
    private static final String PROPIEDAD_DURACION_TOKEN = "token.duration.ms";
    private static final int TAMANO_HMAC_MINIMO_BYTES = 32;
    private static final int TAMANO_MAXIMO_ARCHIVO_LLAVE_BYTES = 16384;

    private static final String[] PROPIEDADES_SMTP = {
        "smtp.host",
        "smtp.port",
        "smtp.username",
        "smtp.password",
        "smtp.from"
    };

    private final PrivateKey llavePrivadaServidor;
    private final byte[] llaveHmacToken;
    private final byte[] llaveHmacMfa;
    private final long duracionTokenMs;
    private final Properties propiedadesCorreo;
    private final CifradorDatosOrden cifradorDatosOrden;

    private ConfiguracionSeguridadServidor(
            PrivateKey llavePrivadaServidor,
            byte[] llaveHmacToken,
            byte[] llaveHmacMfa,
            long duracionTokenMs,
            Properties propiedadesCorreo,
            CifradorDatosOrden cifradorDatosOrden) {
        this.llavePrivadaServidor = llavePrivadaServidor;
        this.llaveHmacToken = llaveHmacToken;
        this.llaveHmacMfa = llaveHmacMfa;
        this.duracionTokenMs = duracionTokenMs;
        this.propiedadesCorreo = propiedadesCorreo;
        this.cifradorDatosOrden = cifradorDatosOrden;
    }

         public static ConfiguracionSeguridadServidor cargarDesdeArchivo()
            throws IOException {
        String rutaConfiguracion = System.getProperty(PROPIEDAD_RUTA);
        if (rutaConfiguracion == null || rutaConfiguracion.trim().isEmpty()) {
            throw new IOException(
                    "No se indicó la ruta de configuración de autenticación.");
        }

        Path archivo = Paths.get(rutaConfiguracion).toAbsolutePath().normalize();
        if (!Files.isRegularFile(archivo)) {
            throw new IOException(
                    "No se encontró el archivo de configuración de autenticación.");
        }

        Properties propiedades = new Properties();
        try (Reader lector = Files.newBufferedReader(
                archivo, StandardCharsets.UTF_8)) {
            propiedades.load(lector);
        }

        byte[] llaveToken = null;
        byte[] llaveMfa = null;
        CifradorDatosOrden cifrador = null;
        boolean transferenciaExitosa = false;
        try {
            PrivateKey llavePrivada = leerLlavePrivada(propiedades);
            llaveToken = leerLlave(
                    propiedades, PROPIEDAD_LLAVE_TOKEN,
                    TAMANO_HMAC_MINIMO_BYTES, Integer.MAX_VALUE);
            llaveMfa = leerLlave(
                    propiedades, PROPIEDAD_LLAVE_MFA,
                    TAMANO_HMAC_MINIMO_BYTES, Integer.MAX_VALUE);
            long duracionTokenMs = leerDuracionToken(propiedades);
            Properties correo = leerPropiedadesCorreo(propiedades);
            cifrador = cargarCifradorDatosOrden();

            ConfiguracionSeguridadServidor configuracion =
                    new ConfiguracionSeguridadServidor(
                            llavePrivada, llaveToken, llaveMfa, duracionTokenMs,
                            correo, cifrador);
            llaveToken = null;
            llaveMfa = null;
            cifrador = null;
            transferenciaExitosa = true;
            return configuracion;
        } finally {
            limpiar(llaveToken);
            limpiar(llaveMfa);
            if (!transferenciaExitosa && cifrador != null) {
                cifrador.close();
            }
        }
    }

         public static CifradorDatosOrden cargarCifradorDatosOrden()
            throws IOException {
        String rutaConfigurada =
                System.getProperty(PROPIEDAD_RUTA_LLAVE_ORDENES);
        if (rutaConfigurada == null || rutaConfigurada.trim().isEmpty()) {
            throw new IOException(
                    "No se indicó la ruta de la llave AES de las órdenes.");
        }

        final Path archivoLlave;
        try {
            archivoLlave = Paths.get(rutaConfigurada)
                    .toAbsolutePath().normalize();
        } catch (InvalidPathException excepcion) {
            throw new IOException(
                    "La ruta de la llave AES de las órdenes no es válida.",
                    excepcion);
        }
        if (!Files.isRegularFile(archivoLlave)) {
            throw new IOException(
                    "No se encontró el archivo de la llave AES de las órdenes.");
        }

        byte[] llave = leerLlaveAes(archivoLlave);
        try {
            return new CifradorDatosOrden(llave);
        } finally {
            limpiar(llave);
        }
    }

    public PrivateKey getLlavePrivadaServidor() {
        return llavePrivadaServidor;
    }

    public byte[] getLlaveHmacToken() {
        return llaveHmacToken.clone();
    }

    public byte[] getLlaveHmacMfa() {
        return llaveHmacMfa.clone();
    }

    public long getDuracionTokenMs() {
        return duracionTokenMs;
    }

    public Properties getPropiedadesCorreo() {
        Properties copia = new Properties();
        copia.putAll(propiedadesCorreo);
        return copia;
    }

    public CifradorDatosOrden getCifradorDatosOrden() {
        return cifradorDatosOrden;
    }

    @Override
    public void close() {
        limpiar(llaveHmacToken);
        limpiar(llaveHmacMfa);
        cifradorDatosOrden.close();
    }

    private static PrivateKey leerLlavePrivada(Properties propiedades)
            throws IOException {
        String ruta = propiedades.getProperty(PROPIEDAD_LLAVE_PRIVADA_RSA);
        if (ruta == null || ruta.trim().isEmpty()) {
            throw new IOException(
                    "Falta una propiedad requerida de autenticación.");
        }

        Path archivo = Paths.get(ruta.trim()).toAbsolutePath().normalize();
        if (!Files.isRegularFile(archivo)) {
            throw new IOException(
                    "No se encontró el archivo de llave privada del servidor.");
        }

        long tamano;
        try {
            tamano = Files.size(archivo);
        } catch (IOException excepcion) {
            throw new IOException(
                    "No se pudo leer la llave privada del servidor.", excepcion);
        }
        if (tamano <= 0 || tamano > TAMANO_MAXIMO_ARCHIVO_LLAVE_BYTES) {
            throw new IOException(
                    "El archivo de llave privada del servidor no es válido.");
        }

        byte[] codificacion = Files.readAllBytes(archivo);
        try {
            PrivateKey llave = KeyFactory.getInstance("RSA")
                    .generatePrivate(new PKCS8EncodedKeySpec(codificacion));
            if (!(llave instanceof RSAKey)
                    || ((RSAKey) llave).getModulus().bitLength() < 2048
                    || ((RSAKey) llave).getModulus().bitLength() > 4096) {
                throw new IOException(
                        "La llave privada del servidor no tiene un tamaño válido.");
            }
            return llave;
        } catch (GeneralSecurityException excepcion) {
            throw new IOException(
                    "No se pudo cargar la llave privada RSA del servidor.",
                    excepcion);
        } finally {
            limpiar(codificacion);
        }
    }

    private static byte[] leerLlave(
            Properties propiedades, String nombre, int minimoBytes,
            int maximoBytes) throws IOException {
        String valor = propiedades.getProperty(nombre);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IOException(
                    "Falta una propiedad requerida de autenticación.");
        }
        final byte[] llave;
        try {
            llave = Base64.getDecoder().decode(valor.trim());
        } catch (IllegalArgumentException excepcion) {
            throw new IOException(
                    "Una llave de autenticación no tiene un formato válido.",
                    excepcion);
        }
        if (llave.length < minimoBytes || llave.length > maximoBytes) {
            limpiar(llave);
            throw new IOException(
                    "Una llave de autenticación no tiene el tamaño requerido.");
        }
        return llave;
    }

    private static long leerDuracionToken(Properties propiedades)
            throws IOException {
        String valor = propiedades.getProperty(PROPIEDAD_DURACION_TOKEN);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IOException(
                    "Falta una propiedad requerida de autenticación.");
        }
        try {
            long duracion = Long.parseLong(valor.trim());
            if (duracion <= 0) {
                throw new NumberFormatException();
            }
            return duracion;
        } catch (NumberFormatException excepcion) {
            throw new IOException(
                    "La duración configurada para el token no es válida.",
                    excepcion);
        }
    }

    private static Properties leerPropiedadesCorreo(Properties propiedades)
            throws IOException {
        Properties correo = new Properties();
        for (String nombre : PROPIEDADES_SMTP) {
            String valor = propiedades.getProperty(nombre);
            if (valor == null || valor.trim().isEmpty()) {
                throw new IOException(
                        "Falta una propiedad requerida de configuración SMTP.");
            }
            correo.setProperty(nombre, valor.trim());
        }
        try {
            int puerto = Integer.parseInt(correo.getProperty("smtp.port"));
            if (puerto < 1 || puerto > 65535) {
                throw new NumberFormatException();
            }
        } catch (NumberFormatException excepcion) {
            throw new IOException(
                    "El puerto SMTP configurado no es válido.", excepcion);
        }
        return correo;
    }

    private static byte[] leerLlaveAes(Path archivoLlave) throws IOException {
        byte[] llave = new byte[CifradorAesGcm.TAMANO_LLAVE_BYTES];
        boolean lecturaCompleta = false;
        try {
            try (InputStream entrada = Files.newInputStream(archivoLlave)) {
                int leidos = 0;
                while (leidos < llave.length) {
                    int cantidad = entrada.read(llave, leidos, llave.length - leidos);
                    if (cantidad < 0) {
                        throw new IOException(
                                "El archivo de la llave AES debe contener exactamente 32 bytes.");
                    }
                    leidos += cantidad;
                }
                if (entrada.read() != -1) {
                    throw new IOException(
                            "El archivo de la llave AES debe contener exactamente 32 bytes.");
                }
            }
            lecturaCompleta = true;
            return llave;
        } finally {
            if (!lecturaCompleta) {
                limpiar(llave);
            }
        }
    }

    private static void limpiar(byte[] datos) {
        if (datos != null) {
            Arrays.fill(datos, (byte) 0);
        }
    }
}
