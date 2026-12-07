package securevault.server.seguridad;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import securevault.server.datos.TokenRevocadoRepository;

/** Emite, valida y revoca tokens de sesión HMAC-SHA256. */
public final class ServicioTokenHmac {

    private static final String ALGORITMO_MAC = "HmacSHA256";
    private static final String ENCABEZADO_CODIFICADO =
            Base64.getUrlEncoder()
                    .withoutPadding()
                    .encodeToString(
                            "{\"alg\":\"HS256\",\"typ\":\"JWT\"}"
                                    .getBytes(StandardCharsets.US_ASCII));
    private static final int TAMANO_MINIMO_LLAVE_BYTES = 32;
    private static final int MAX_TAMANO_TOKEN = 2048;
    private static final Pattern FORMATO_ROL =
            Pattern.compile("[A-Z_]{1,20}");

    private final byte[] llaveHmac;
    private final long duracionTokenMs;
    private final TokenRevocadoRepository tokensRevocados;

    public ServicioTokenHmac(
            byte[] llaveHmac,
            long duracionTokenMs,
            TokenRevocadoRepository tokensRevocados) {

        Objects.requireNonNull(llaveHmac, "La llave HMAC es obligatoria");
        if (llaveHmac.length < TAMANO_MINIMO_LLAVE_BYTES) {
            throw new IllegalArgumentException(
                    "La llave HMAC debe medir al menos 32 bytes");
        }
        if (duracionTokenMs <= 0) {
            throw new IllegalArgumentException(
                    "La duración del token debe ser positiva");
        }

        this.llaveHmac = llaveHmac.clone();
        this.duracionTokenMs = duracionTokenMs;
        this.tokensRevocados = Objects.requireNonNull(tokensRevocados);
    }

    public TokenEmitido emitir(
            UsuarioAutenticado usuario,
            long ahoraEpochMs)
            throws GeneralSecurityException {

        Objects.requireNonNull(usuario, "El usuario es obligatorio");
        if (usuario.getUsuarioId() <= 0) {
            throw new IllegalArgumentException(
                    "El usuarioId debe ser positivo");
        }
        if (!esRolValido(usuario.getRolCodigo())) {
            throw new IllegalArgumentException(
                    "El rol del usuario no es válido");
        }
        if (ahoraEpochMs < 0) {
            throw new IllegalArgumentException(
                    "La fecha de emisión no es válida");
        }

        long expiraEnMs = Math.addExact(ahoraEpochMs, duracionTokenMs);
        String jti = UUID.randomUUID().toString();
        String contenido = "1|"
                + usuario.getUsuarioId() + "|"
                + usuario.getRolCodigo() + "|"
                + ahoraEpochMs + "|"
                + expiraEnMs + "|"
                + jti;

        byte[] contenidoBytes =
                contenido.getBytes(StandardCharsets.US_ASCII);
        byte[] firma = null;
        byte[] datosFirmadosBytes = null;

        try {
            String carga = Base64.getUrlEncoder()
                    .withoutPadding()
                    .encodeToString(contenidoBytes);

            String datosFirmados = ENCABEZADO_CODIFICADO + "." + carga;
            datosFirmadosBytes =
                    datosFirmados.getBytes(StandardCharsets.US_ASCII);
            firma = calcularFirma(datosFirmadosBytes);

            String token = datosFirmados + "."
                    + Base64.getUrlEncoder()
                            .withoutPadding()
                            .encodeToString(firma);
            return new TokenEmitido(token, expiraEnMs);
        } finally {
            Arrays.fill(contenidoBytes, (byte) 0);
            if (firma != null) {
                Arrays.fill(firma, (byte) 0);
            }
            if (datosFirmadosBytes != null) {
                Arrays.fill(datosFirmadosBytes, (byte) 0);
            }
        }
    }

    public Optional<Token> validar(
            String token,
            long ahoraEpochMs)
            throws GeneralSecurityException, SQLException {

        if (ahoraEpochMs < 0) {
            return Optional.empty();
        }

        Token datos = decodificarYVerificarFirma(token);
        if (datos == null
                || datos.getEmitidoEnMs() > ahoraEpochMs
                || datos.getExpiraEnMs() <= ahoraEpochMs
                || tokensRevocados.estaRevocado(datos.getJti())) {
            return Optional.empty();
        }

        return Optional.of(datos);
    }

    /**
     * Revoca un token con firma válida. Repetir la revocación es inocuo.
     * Un token ya expirado se considera cerrado y no se agrega a la tabla.
     */
    public boolean revocar(
            String token,
            String motivo,
            long ahoraEpochMs)
            throws GeneralSecurityException, SQLException {

        if (ahoraEpochMs < 0) {
            return false;
        }

        Token datos = decodificarYVerificarFirma(token);
        if (datos == null) {
            return false;
        }

        if (tokensRevocados.estaRevocado(datos.getJti())
                || datos.getExpiraEnMs() <= ahoraEpochMs) {
            return true;
        }

        tokensRevocados.registrarRevocacion(
                datos.getJti(),
                datos.getUsuarioId(),
                datos.getEmitidoEnMs(),
                datos.getExpiraEnMs(),
                motivo);

        return true;
    }

    private Token decodificarYVerificarFirma(String token)
            throws GeneralSecurityException {

        if (token == null
                || token.isEmpty()
                || token.length() > MAX_TAMANO_TOKEN) {
            return null;
        }

        int separadorEncabezado = token.indexOf('.');
        int separadorFirma = token.lastIndexOf('.');
        if (separadorEncabezado <= 0
                || separadorFirma <= separadorEncabezado + 1
                || separadorFirma == token.length() - 1
                || separadorFirma
                        != token.indexOf('.', separadorEncabezado + 1)) {
            return null;
        }

        String encabezado = token.substring(0, separadorEncabezado);
        if (!ENCABEZADO_CODIFICADO.equals(encabezado)) {
            return null;
        }

        String carga = token.substring(
                separadorEncabezado + 1, separadorFirma);
        String firmaCodificada = token.substring(separadorFirma + 1);
        String datosFirmados = encabezado + "." + carga;

        byte[] firmaRecibida = null;
        byte[] firmaEsperada = null;
        byte[] datosFirmadosBytes = null;
        byte[] contenidoBytes = null;

        try {
            firmaRecibida =
                    Base64.getUrlDecoder().decode(firmaCodificada);
            datosFirmadosBytes =
                    datosFirmados.getBytes(StandardCharsets.US_ASCII);
            firmaEsperada = calcularFirma(datosFirmadosBytes);

            if (!MessageDigest.isEqual(firmaRecibida, firmaEsperada)) {
                return null;
            }

            contenidoBytes = Base64.getUrlDecoder().decode(carga);
            String contenido = new String(
                    contenidoBytes, StandardCharsets.US_ASCII);
            String[] campos = contenido.split("\\|", -1);

            if (campos.length != 6 || !"1".equals(campos[0])) {
                return null;
            }

            long usuarioId = Long.parseLong(campos[1]);
            String rolCodigo = campos[2];
            long emitidoEnMs = Long.parseLong(campos[3]);
            long expiraEnMs = Long.parseLong(campos[4]);
            String jti = campos[5];

            if (usuarioId <= 0
                    || !esRolValido(rolCodigo)
                    || emitidoEnMs < 0
                    || expiraEnMs <= emitidoEnMs
                    || expiraEnMs - emitidoEnMs > duracionTokenMs
                    || !esJtiValido(jti)) {
                return null;
            }

            return new Token(
                    usuarioId,
                    rolCodigo,
                    emitidoEnMs,
                    expiraEnMs,
                    jti);
        } catch (IllegalArgumentException excepcion) {
            return null;
        } finally {
            if (firmaRecibida != null) {
                Arrays.fill(firmaRecibida, (byte) 0);
            }
            if (firmaEsperada != null) {
                Arrays.fill(firmaEsperada, (byte) 0);
            }
            if (datosFirmadosBytes != null) {
                Arrays.fill(datosFirmadosBytes, (byte) 0);
            }
            if (contenidoBytes != null) {
                Arrays.fill(contenidoBytes, (byte) 0);
            }
        }
    }

    private byte[] calcularFirma(byte[] datos)
            throws GeneralSecurityException {

        Mac mac = Mac.getInstance(ALGORITMO_MAC);
        mac.init(new SecretKeySpec(llaveHmac, ALGORITMO_MAC));
        return mac.doFinal(datos);
    }

    private static boolean esRolValido(String rolCodigo) {
        return rolCodigo != null
                && FORMATO_ROL.matcher(rolCodigo).matches();
    }

    private static boolean esJtiValido(String jti) {
        if (jti == null) {
            return false;
        }
        try {
            return UUID.fromString(jti).toString().equals(jti);
        } catch (IllegalArgumentException excepcion) {
            return false;
        }
    }
}
