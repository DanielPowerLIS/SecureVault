package securevault.server.seguridad;

import java.io.UnsupportedEncodingException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import securevault.comun.cifrado.CifradorAesGcm;
import securevault.comun.cifrado.ExcepcionCifrado;

public final class ServicioTotp {

    private static final int TAMANO_SECRETO_BYTES = 20;
    private static final int DIGITOS_CODIGO = 6;
    private static final int SEGUNDOS_POR_PERIODO = 30;
    private static final int VENTANA_PERIODOS = 1;
    private static final long MODULO_CODIGO = 1_000_000L;
    private static final char[] ALFABETO_BASE32 =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".toCharArray();

    private final CifradorAesGcm cifrador;
    private final byte[] llaveCifrado;
    private final SecureRandom aleatorio;

    public ServicioTotp(byte[] llaveCifrado) {
        Objects.requireNonNull(llaveCifrado, "La llave es obligatoria");
        if (llaveCifrado.length != CifradorAesGcm.TAMANO_LLAVE_BYTES) {
            throw new IllegalArgumentException(
                    "La llave AES debe medir 32 bytes");
        }

        this.cifrador = new CifradorAesGcm();
        this.llaveCifrado = llaveCifrado.clone();
        this.aleatorio = new SecureRandom();
    }

    public byte[] generarSecreto() {
        byte[] secreto = new byte[TAMANO_SECRETO_BYTES];
        aleatorio.nextBytes(secreto);
        return secreto;
    }

    public byte[] cifrarSecreto(byte[] secreto) throws ExcepcionCifrado {
        validarSecreto(secreto);
        return cifrador.cifrar(llaveCifrado, secreto);
    }

    public String crearUriRegistro(
            String emisor,
            String nombreUsuario,
            byte[] secreto) {

        validarSecreto(secreto);
        if (emisor == null || emisor.trim().isEmpty()) {
            throw new IllegalArgumentException("El emisor es obligatorio");
        }
        if (nombreUsuario == null || nombreUsuario.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "El nombre de usuario es obligatorio");
        }

        String emisorLimpio = emisor.trim();
        String etiqueta = codificarUri(
                emisorLimpio + ":" + nombreUsuario.trim());
        String emisorCodificado = codificarUri(emisorLimpio);

        return "otpauth://totp/" + etiqueta
                + "?secret=" + codificarBase32(secreto)
                + "&issuer=" + emisorCodificado
                + "&algorithm=SHA1&digits=6&period=30";
    }

    public boolean validar(
            String codigo,
            byte[] secretoCifrado,
            long ahoraEpochMs)
            throws GeneralSecurityException, ExcepcionCifrado {

        if (!esCodigoValido(codigo) || ahoraEpochMs < 0) {
            return false;
        }

        byte[] secreto = cifrador.descifrar(
                llaveCifrado, secretoCifrado);

        try {
            long periodoActual =
                    (ahoraEpochMs / 1000L) / SEGUNDOS_POR_PERIODO;

            byte[] codigoRecibido =
                    codigo.getBytes(StandardCharsets.US_ASCII);

            for (int diferencia = -VENTANA_PERIODOS;
                    diferencia <= VENTANA_PERIODOS;
                    diferencia++) {

                long periodo = periodoActual + diferencia;
                if (periodo < 0) {
                    continue;
                }

                byte[] codigoEsperado = generarCodigo(secreto, periodo)
                        .getBytes(StandardCharsets.US_ASCII);
                boolean coincide = MessageDigest.isEqual(
                        codigoRecibido, codigoEsperado);
                Arrays.fill(codigoEsperado, (byte) 0);

                if (coincide) {
                    Arrays.fill(codigoRecibido, (byte) 0);
                    return true;
                }
            }

            Arrays.fill(codigoRecibido, (byte) 0);
            return false;
        } finally {
            Arrays.fill(secreto, (byte) 0);
        }
    }

    private static String generarCodigo(byte[] secreto, long periodo)
            throws GeneralSecurityException {

        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(secreto, "HmacSHA1"));

        byte[] contador = ByteBuffer.allocate(Long.BYTES)
                .putLong(periodo)
                .array();
        byte[] resultado = mac.doFinal(contador);
        Arrays.fill(contador, (byte) 0);

        try {
            int desplazamiento = resultado[resultado.length - 1] & 0x0f;
            int valor = ((resultado[desplazamiento] & 0x7f) << 24)
                    | ((resultado[desplazamiento + 1] & 0xff) << 16)
                    | ((resultado[desplazamiento + 2] & 0xff) << 8)
                    | (resultado[desplazamiento + 3] & 0xff);

            return String.format(
                    Locale.ROOT,
                    "%06d",
                    valor % MODULO_CODIGO);
        } finally {
            Arrays.fill(resultado, (byte) 0);
        }
    }

    private static boolean esCodigoValido(String codigo) {
        if (codigo == null || codigo.length() != DIGITOS_CODIGO) {
            return false;
        }
        for (int i = 0; i < codigo.length(); i++) {
            if (codigo.charAt(i) < '0' || codigo.charAt(i) > '9') {
                return false;
            }
        }
        return true;
    }

    private static void validarSecreto(byte[] secreto) {
        Objects.requireNonNull(secreto, "El secreto es obligatorio");
        if (secreto.length != TAMANO_SECRETO_BYTES) {
            throw new IllegalArgumentException(
                    "El secreto TOTP debe medir 20 bytes");
        }
    }

    private static String codificarBase32(byte[] datos) {
        StringBuilder resultado = new StringBuilder();
        int buffer = 0;
        int bitsDisponibles = 0;

        for (byte dato : datos) {
            buffer = (buffer << 8) | (dato & 0xff);
            bitsDisponibles += 8;

            while (bitsDisponibles >= 5) {
                int indice = (buffer >> (bitsDisponibles - 5)) & 0x1f;
                resultado.append(ALFABETO_BASE32[indice]);
                bitsDisponibles -= 5;
            }
        }

        if (bitsDisponibles > 0) {
            int indice = (buffer << (5 - bitsDisponibles)) & 0x1f;
            resultado.append(ALFABETO_BASE32[indice]);
        }

        return resultado.toString();
    }

    private static String codificarUri(String valor) {
        try {
            return java.net.URLEncoder.encode(valor, "UTF-8")
                    .replace("+", "%20");
        } catch (UnsupportedEncodingException excepcion) {
            throw new IllegalStateException(
                    "UTF-8 no está disponible", excepcion);
        }
    }
}
