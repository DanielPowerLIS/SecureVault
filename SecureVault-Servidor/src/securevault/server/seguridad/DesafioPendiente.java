package securevault.server.seguridad;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Estado temporal de un desafío MFA pendiente.
 * No conserva el código en claro; solo guarda su HMAC.
 */
final class DesafioPendiente {

    private final UsuarioAutenticado usuario;
    private final byte[] codigoHmac;
    private final long expiraEnMs;
    private int intentos;

    DesafioPendiente(
            UsuarioAutenticado usuario,
            byte[] codigoHmac,
            long expiraEnMs) {
        if (usuario == null || codigoHmac == null || expiraEnMs < 0) {
            throw new IllegalArgumentException(
                    "Los datos del desafío MFA no son válidos");
        }
        this.usuario = usuario;
        this.codigoHmac = codigoHmac.clone();
        this.expiraEnMs = expiraEnMs;
    }

    UsuarioAutenticado getUsuario() {
        return usuario;
    }

    long getExpiraEnMs() {
        return expiraEnMs;
    }

    int getIntentos() {
        return intentos;
    }

    void incrementarIntentos() {
        intentos++;
    }

    boolean coincideCodigo(byte[] hmacRecibido) {
        return hmacRecibido != null
                && MessageDigest.isEqual(codigoHmac, hmacRecibido);
    }

    void limpiar() {
        Arrays.fill(codigoHmac, (byte) 0);
    }
}
