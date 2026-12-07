package securevault.comun.dominio;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 *
 * @author adair
 */
public final class DocumentoRespaldo {

    public static final int TAMANO_MAXIMO_BYTES = 512 * 1024;

    private final String nombreArchivo;
    private final String tipoMime;
    private final byte[] contenidoArchivo;
    private final byte[] hashArchivo;

    public DocumentoRespaldo(
            String nombreArchivo,
            String tipoMime,
            byte[] contenidoArchivo) {

        if (nombreArchivo == null || nombreArchivo.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "El nombre del archivo es obligatorio.");
        }

        String nombreNormalizado = nombreArchivo.trim();
        if (nombreNormalizado.codePointCount(0, nombreNormalizado.length()) > 255
                || nombreNormalizado.contains("/")
                || nombreNormalizado.contains("\\")
                || nombreNormalizado.codePoints().anyMatch(Character::isISOControl)
                || ".".equals(nombreNormalizado)
                || "..".equals(nombreNormalizado)) {
            throw new IllegalArgumentException(
                    "El nombre debe tener hasta 255 caracteres y no incluir rutas ni caracteres de control.");
        }

        if (tipoMime == null || tipoMime.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "El tipo MIME es obligatorio.");
        }

        String mimeNormalizado = tipoMime.trim();
        if (mimeNormalizado.codePointCount(0, mimeNormalizado.length()) > 100
                || !mimeNormalizado.matches("[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+")) {
            throw new IllegalArgumentException(
                    "El tipo MIME debe tener formato tipo/subtipo y hasta 100 caracteres.");
        }

        if (contenidoArchivo == null || contenidoArchivo.length == 0) {
            throw new IllegalArgumentException(
                    "El documento de respaldo no puede estar vacío.");
        }

        if (contenidoArchivo.length > TAMANO_MAXIMO_BYTES) {
            throw new IllegalArgumentException(
                    "El documento de respaldo no puede superar 512 KiB.");
        }

        this.nombreArchivo = nombreNormalizado;
        this.tipoMime = mimeNormalizado;
        this.contenidoArchivo = Arrays.copyOf(
                contenidoArchivo, contenidoArchivo.length);
        this.hashArchivo = calcularHash(this.contenidoArchivo);
    }

    private static byte[] calcularHash(byte[] contenidoArchivo) {
        try {
            return MessageDigest.getInstance("SHA-256")
                    .digest(contenidoArchivo);
        } catch (NoSuchAlgorithmException excepcion) {
            throw new IllegalStateException(
                    "SHA-256 no está disponible.", excepcion);
        }
    }

    public String getNombreArchivo() {
        return nombreArchivo;
    }

    public String getTipoMime() {
        return tipoMime;
    }

    public byte[] getContenidoArchivo() {
        return Arrays.copyOf(contenidoArchivo, contenidoArchivo.length);
    }

    public byte[] getHashArchivo() {
        return Arrays.copyOf(hashArchivo, hashArchivo.length);
    }

    public int getTamanoBytes() {
        return contenidoArchivo.length;
    }

    @Override
    public String toString() {
        return nombreArchivo;
    }
}
