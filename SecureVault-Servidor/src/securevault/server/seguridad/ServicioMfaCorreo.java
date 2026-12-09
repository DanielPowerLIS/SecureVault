package securevault.server.seguridad;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.mail.Authenticator;
import javax.mail.Message;
import javax.mail.MessagingException;
import javax.mail.PasswordAuthentication;
import javax.mail.Session;
import javax.mail.Transport;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;
import securevault.server.datos.UsuarioRepository;

/**
 * Envía códigos MFA por correo y verifica desafíos temporales en memoria.
 * La configuración SMTP y la llave HMAC se reciben desde configuración
 * externa; la clase no carga ni registra secretos.
 */
public final class ServicioMfaCorreo {

    private static final String ALGORITMO_HMAC = "HmacSHA256";
    private static final int LONGITUD_LLAVE_HMAC_MINIMA = 32;
    private static final int DIGITOS_CODIGO = 6;
    private static final int RANGO_CODIGO = 1_000_000;
    private static final long VIGENCIA_MS = 3 * 60 * 1000L;
    private static final int INTENTOS_MAXIMOS = 5;

    private final UsuarioRepository usuarios;
    private final Properties configuracionCorreo;
    private final byte[] llaveHmacCodigo;
    private final SecureRandom aleatorio = new SecureRandom();
    private final ConcurrentMap<String, DesafioPendiente> desafios =
            new ConcurrentHashMap<>();

    public ServicioMfaCorreo(
            UsuarioRepository usuarios,
            Properties configuracionCorreo,
            byte[] llaveHmacCodigo) {

        if (usuarios == null
                || configuracionCorreo == null
                || llaveHmacCodigo == null) {
            throw new IllegalArgumentException(
                    "Falta configuración para el MFA por correo");
        }
        if (llaveHmacCodigo.length < LONGITUD_LLAVE_HMAC_MINIMA) {
            throw new IllegalArgumentException(
                    "La llave HMAC del MFA debe medir al menos 32 bytes");
        }

        this.usuarios = usuarios;
        this.configuracionCorreo = new Properties();
        this.configuracionCorreo.putAll(configuracionCorreo);
        this.llaveHmacCodigo = llaveHmacCodigo.clone();
    }

    /**
     * Crea el desafío, guarda solo el HMAC del código y envía el código.
     *
     * @param usuario identidad cuya contraseña ya fue verificada
     * @param ahoraEpochMs hora actual del servidor
     * @return identificador y vencimiento del desafío
     * @throws SQLException si falta un correo verificado o falla JDBC
     * @throws GeneralSecurityException si falla la generación del HMAC
     * @throws IOException si la configuración o el envío SMTP falla
     */
    public DesafioMfaCorreo enviarCodigo(
            UsuarioAutenticado usuario,
            long ahoraEpochMs)
            throws SQLException, GeneralSecurityException, IOException {

        if (usuario == null || usuario.getUsuarioId() <= 0) {
            throw new IllegalArgumentException("El usuario no es válido");
        }
        if (ahoraEpochMs < 0) {
            throw new IllegalArgumentException("La hora no es válida");
        }

        Optional<String> correoEncontrado =
                usuarios.buscarCorreoVerificadoPorUsuarioId(
                        usuario.getUsuarioId());
        if (!correoEncontrado.isPresent()) {
            throw new SQLException(
                    "El usuario no tiene un correo verificado disponible");
        }

        limpiarExpirados(ahoraEpochMs);

        String id = UUID.randomUUID().toString();
        long expiraEnMs = Math.addExact(ahoraEpochMs, VIGENCIA_MS);
        char[] codigo = generarCodigo();
        byte[] codigoHmac = null;
        DesafioPendiente desafio = null;

        try {
            codigoHmac = calcularHmac(id, codigo);
            desafio = new DesafioPendiente(
                    usuario, codigoHmac, expiraEnMs);
            desafios.put(id, desafio);

            try {
                enviarCorreo(correoEncontrado.get(), codigo);
            } catch (IOException | RuntimeException excepcion) {
                quitarDesafio(id, desafio);
                throw excepcion;
            }

            return new DesafioMfaCorreo(id, expiraEnMs);
        } finally {
            Arrays.fill(codigo, '\0');
            limpiar(codigoHmac);
        }
    }

    /**
     * Comprueba el código, consume el desafío al acertar y limpia el arreglo.
     */
    public Optional<UsuarioAutenticado> verificarCodigo(
            String desafioMfaId,
            char[] codigo,
            long ahoraEpochMs)
            throws GeneralSecurityException {

        try {
            if (desafioMfaId == null || codigo == null || ahoraEpochMs < 0) {
                return Optional.empty();
            }

            limpiarExpirados(ahoraEpochMs);

            DesafioPendiente desafio = desafios.get(desafioMfaId);
            if (desafio == null) {
                return Optional.empty();
            }

            synchronized (desafio) {
                if (ahoraEpochMs >= desafio.getExpiraEnMs()
                        || desafio.getIntentos() >= INTENTOS_MAXIMOS) {
                    quitarDesafio(desafioMfaId, desafio);
                    return Optional.empty();
                }

                desafio.incrementarIntentos();
                byte[] hmacRecibido = null;
                try {
                    boolean formatoValido = esCodigoValido(codigo);
                    if (formatoValido) {
                        hmacRecibido = calcularHmac(desafioMfaId, codigo);
                    }

                    boolean coincide = hmacRecibido != null
                            && desafio.coincideCodigo(hmacRecibido);
                    if (coincide) {
                        UsuarioAutenticado usuario = desafio.getUsuario();
                        quitarDesafio(desafioMfaId, desafio);
                        return Optional.of(usuario);
                    }

                    if (desafio.getIntentos() >= INTENTOS_MAXIMOS) {
                        quitarDesafio(desafioMfaId, desafio);
                    }
                    return Optional.empty();
                } finally {
                    limpiar(hmacRecibido);
                }
            }
        } finally {
            if (codigo != null) {
                Arrays.fill(codigo, '\0');
            }
        }
    }

    public void enviarCodigoDecision(long usuarioId, char[] codigo) throws SQLException, IOException {
        try {
            if (usuarioId <= 0 || codigo == null || !esCodigoValido(codigo)) {
                throw new IllegalArgumentException("El usuario y el código de decisión deben ser válidos.");
            }
            Optional<String> correo = usuarios.buscarCorreoVerificadoPorUsuarioId(usuarioId);
            if (!correo.isPresent()) {
                throw new SQLException("El usuario no tiene un correo verificado disponible.");
            }
            enviarCorreo(correo.get(), codigo, "Código de decisión SecureVault",
                    "Tu código para autorizar o rechazar una orden es: ");
        } finally {
            if (codigo != null) {
                Arrays.fill(codigo, '\0');
            }
        }
    }

    private char[] generarCodigo() {
        int numero = aleatorio.nextInt(RANGO_CODIGO);
        char[] codigo = new char[DIGITOS_CODIGO];
        for (int indice = DIGITOS_CODIGO - 1; indice >= 0; indice--) {
            codigo[indice] = (char) ('0' + numero % 10);
            numero /= 10;
        }
        return codigo;
    }

    private byte[] calcularHmac(String desafioId, char[] codigo)
            throws GeneralSecurityException {

        byte[] idBytes = desafioId.getBytes(StandardCharsets.US_ASCII);
        byte[] material = new byte[idBytes.length + 1 + codigo.length];
        System.arraycopy(idBytes, 0, material, 0, idBytes.length);
        material[idBytes.length] = 0;
        for (int indice = 0; indice < codigo.length; indice++) {
            material[idBytes.length + 1 + indice] = (byte) codigo[indice];
        }

        try {
            Mac mac = Mac.getInstance(ALGORITMO_HMAC);
            mac.init(new SecretKeySpec(llaveHmacCodigo, ALGORITMO_HMAC));
            return mac.doFinal(material);
        } finally {
            limpiar(idBytes);
            limpiar(material);
        }
    }

    private static boolean esCodigoValido(char[] codigo) {
        if (codigo.length != DIGITOS_CODIGO) {
            return false;
        }
        for (char digito : codigo) {
            if (digito < '0' || digito > '9') {
                return false;
            }
        }
        return true;
    }

    private void enviarCorreo(String correo, char[] codigo) throws IOException {
        enviarCorreo(correo, codigo, "Código de verificación SecureVault",
                "Tu código de verificación es: ");
    }

    private void enviarCorreo(String correo, char[] codigo, String asunto,
            String descripcionCodigo) throws IOException {
        final String usuarioSmtp = requerido("smtp.username");
        final String contrasenaSmtp = requerido("smtp.password");

        Properties smtp = new Properties();
        smtp.setProperty("mail.smtp.auth", "true");
        smtp.setProperty("mail.smtp.starttls.enable", "true");
        smtp.setProperty("mail.smtp.starttls.required", "true");
        smtp.setProperty("mail.smtp.ssl.checkserveridentity", "true");
        smtp.setProperty("mail.smtp.host", requerido("smtp.host"));
        smtp.setProperty("mail.smtp.port", requerido("smtp.port"));
        smtp.setProperty("mail.smtp.connectiontimeout", "5000");
        smtp.setProperty("mail.smtp.timeout", "5000");
        smtp.setProperty("mail.smtp.writetimeout", "5000");

        Session sesion = Session.getInstance(smtp, new Authenticator() {
            @Override
            protected PasswordAuthentication getPasswordAuthentication() {
                return new PasswordAuthentication(usuarioSmtp, contrasenaSmtp);
            }
        });

        try {
            MimeMessage mensaje = new MimeMessage(sesion);
            mensaje.setFrom(new InternetAddress(requerido("smtp.from")));
            mensaje.setRecipients(
                    Message.RecipientType.TO,
                    InternetAddress.parse(correo, false));
            mensaje.setSubject(asunto, "UTF-8");
            mensaje.setText(
                    descripcionCodigo + new String(codigo)
                    + "\nVence en tres minutos.",
                    "UTF-8");
            Transport.send(mensaje);
        } catch (MessagingException excepcion) {
            throw new IOException("No se pudo enviar el código MFA.", excepcion);
        }
    }

    private String requerido(String nombre) throws IOException {
        String valor = configuracionCorreo.getProperty(nombre);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IOException(
                    "Falta una propiedad requerida de configuración de correo.");
        }
        return valor.trim();
    }

    private void limpiarExpirados(long ahoraEpochMs) {
        for (Map.Entry<String, DesafioPendiente> entrada
                : desafios.entrySet()) {
            DesafioPendiente desafio = entrada.getValue();
            synchronized (desafio) {
                if (ahoraEpochMs >= desafio.getExpiraEnMs()) {
                    quitarDesafio(entrada.getKey(), desafio);
                }
            }
        }
    }

    private void quitarDesafio(String id, DesafioPendiente desafio) {
        if (desafios.remove(id, desafio)) {
            desafio.limpiar();
        }
    }

    private static void limpiar(byte[] datos) {
        if (datos != null) {
            Arrays.fill(datos, (byte) 0);
        }
    }

}
