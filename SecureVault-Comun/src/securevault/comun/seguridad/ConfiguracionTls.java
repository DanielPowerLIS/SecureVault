package securevault.comun.seguridad;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Properties;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

/** Carga almacenes TLS desde un archivo externo al repositorio. */
public final class ConfiguracionTls {

    private static final String PROPIEDAD_RUTA = "securevault.tls.config";
    private static final String PREFIJO_KEYSTORE = "tls.keystore";
    private static final String PREFIJO_TRUSTSTORE = "tls.truststore";
    private static final String TIPO_ALMACEN_PREDETERMINADO = "JKS";

    private ConfiguracionTls() {
    }

    /** Crea el contexto del cliente, que valida el certificado del proxy. */
    public static SSLContext crearContextoCliente()
            throws IOException, GeneralSecurityException {
        return crearContexto(false, true);
    }

    /** Crea el contexto del proxy, con certificado propio y confianza central. */
    public static SSLContext crearContextoProxy()
            throws IOException, GeneralSecurityException {
        return crearContexto(true, true);
    }

    /** Crea el contexto del servidor central, con su certificado propio. */
    public static SSLContext crearContextoServidor()
            throws IOException, GeneralSecurityException {
        return crearContexto(true, false);
    }

    private static SSLContext crearContexto(
            boolean requiereKeystore,
            boolean requiereTruststore)
            throws IOException, GeneralSecurityException {

        Properties propiedades = cargarPropiedades();
        KeyManager[] administradoresLlaves = null;
        TrustManager[] administradoresConfianza;

        if (requiereKeystore) {
            administradoresLlaves = cargarAdministradoresLlaves(propiedades);
        }

        if (requiereTruststore) {
            administradoresConfianza =
                    cargarAdministradoresConfianza(propiedades);
        } else {
            TrustManagerFactory fabricaConfianza =
                    TrustManagerFactory.getInstance(
                            TrustManagerFactory.getDefaultAlgorithm());
            fabricaConfianza.init((KeyStore) null);
            administradoresConfianza = fabricaConfianza.getTrustManagers();
        }

        SSLContext contexto = SSLContext.getInstance("TLSv1.2");
        contexto.init(
                administradoresLlaves,
                administradoresConfianza,
                new SecureRandom());
        return contexto;
    }

    private static KeyManager[] cargarAdministradoresLlaves(
            Properties propiedades)
            throws IOException, GeneralSecurityException {

        String valorContrasena = obtenerRequerida(
                propiedades, PREFIJO_KEYSTORE + ".password");
        char[] contrasena = valorContrasena.toCharArray();

        try {
            KeyStore almacen = cargarAlmacen(
                    propiedades, PREFIJO_KEYSTORE, contrasena);
            KeyManagerFactory fabrica = KeyManagerFactory.getInstance(
                    KeyManagerFactory.getDefaultAlgorithm());
            fabrica.init(almacen, contrasena);
            return fabrica.getKeyManagers();
        } finally {
            Arrays.fill(contrasena, '\0');
        }
    }

    private static TrustManager[] cargarAdministradoresConfianza(
            Properties propiedades)
            throws IOException, GeneralSecurityException {

        String valorContrasena = obtenerRequerida(
                propiedades, PREFIJO_TRUSTSTORE + ".password");
        char[] contrasena = valorContrasena.toCharArray();

        try {
            KeyStore almacen = cargarAlmacen(
                    propiedades, PREFIJO_TRUSTSTORE, contrasena);
            TrustManagerFactory fabrica = TrustManagerFactory.getInstance(
                    TrustManagerFactory.getDefaultAlgorithm());
            fabrica.init(almacen);
            return fabrica.getTrustManagers();
        } finally {
            Arrays.fill(contrasena, '\0');
        }
    }

    private static KeyStore cargarAlmacen(
            Properties propiedades,
            String prefijo,
            char[] contrasena)
            throws IOException, GeneralSecurityException {

        String ruta = obtenerRequerida(propiedades, prefijo + ".path");
        String tipo = propiedades.getProperty(
                prefijo + ".type", TIPO_ALMACEN_PREDETERMINADO).trim();
        if (tipo.isEmpty()) {
            tipo = TIPO_ALMACEN_PREDETERMINADO;
        }

        Path archivo = Paths.get(ruta).toAbsolutePath().normalize();
        if (!Files.isRegularFile(archivo)) {
            throw new IOException(
                    "No se encontró uno de los almacenes TLS configurados.");
        }

        KeyStore almacen = KeyStore.getInstance(tipo);
        try (InputStream entrada = Files.newInputStream(archivo)) {
            almacen.load(entrada, contrasena);
        } catch (IOException excepcion) {
            throw new IOException(
                    "No se pudo leer uno de los almacenes TLS configurados.",
                    excepcion);
        }
        return almacen;
    }

    private static Properties cargarPropiedades() throws IOException {
        String ruta = System.getProperty(PROPIEDAD_RUTA);
        if (ruta == null || ruta.trim().isEmpty()) {
            throw new IOException(
                    "No está configurada la ruta del archivo TLS.");
        }

        Path archivo = Paths.get(ruta).toAbsolutePath().normalize();
        if (!Files.isRegularFile(archivo)) {
            throw new IOException(
                    "No se encontró el archivo de configuración TLS.");
        }

        Properties propiedades = new Properties();
        try (Reader lector = Files.newBufferedReader(
                archivo, StandardCharsets.UTF_8)) {
            propiedades.load(lector);
        } catch (IOException excepcion) {
            throw new IOException(
                    "No se pudo leer el archivo de configuración TLS.",
                    excepcion);
        }
        return propiedades;
    }

    private static String obtenerRequerida(
            Properties propiedades,
            String nombre) throws IOException {

        String valor = propiedades.getProperty(nombre);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IOException(
                    "Falta una propiedad requerida en la configuración TLS.");
        }
        return valor.trim();
    }
}
