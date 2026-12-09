package securevault.cliente.seguridad;

import java.util.Objects;
import securevault.comun.dominio.Rol;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;

/**
 *
 * @author adair
 */

public final class SesionUsuario {

    private final UsuarioId usuarioId;
    private final String nombreUsuario;
    private final Rol rol;
    private final String tokenSesion;
    private final long fechaExpiracionEpochMs;

    private SesionUsuario(
            UsuarioId usuarioId,
            String nombreUsuario,
            Rol rol,
            String tokenSesion,
            long fechaExpiracionEpochMs) {
        this.usuarioId = usuarioId;
        this.nombreUsuario = nombreUsuario;
        this.rol = rol;
        this.tokenSesion = tokenSesion;
        this.fechaExpiracionEpochMs = fechaExpiracionEpochMs;
    }

    public static SesionUsuario desdeRespuestaMfa(Mensaje respuesta) {
        Objects.requireNonNull(respuesta, "La respuesta MFA es obligatoria.");
        if (respuesta.getTipo() != TipoMensaje.RESPUESTA_EXITOSA) {
            throw new IllegalArgumentException(
                    "La respuesta no corresponde a una sesión iniciada.");
        }

        String nombreUsuario = leerTextoObligatorio(
                respuesta, Mensaje.CAMPO_NOMBRE_USUARIO, 80);
        String tokenSesion = leerTextoObligatorio(
                respuesta, Mensaje.CAMPO_TOKEN, 2048);
        Rol rol = new Rol(leerTextoObligatorio(
                respuesta, Mensaje.CAMPO_ROL_CODIGO, 20));

        UsuarioId usuarioId = new UsuarioId(leerEnteroPositivo(
                respuesta, Mensaje.CAMPO_USUARIO_ID));
        long fechaExpiracionEpochMs = leerEnteroPositivo(
                respuesta, Mensaje.CAMPO_EXPIRA_EN_MS);

        return new SesionUsuario(usuarioId, nombreUsuario, rol,
                tokenSesion, fechaExpiracionEpochMs);
    }

    public UsuarioId getUsuarioId() {
        return usuarioId;
    }

    public String getNombreUsuario() {
        return nombreUsuario;
    }

    public Rol getRol() {
        return rol;
    }

    public String getTokenSesion() {
        return tokenSesion;
    }

    public long getFechaExpiracionEpochMs() {
        return fechaExpiracionEpochMs;
    }

    public boolean haExpirado() {
        return System.currentTimeMillis() >= fechaExpiracionEpochMs;
    }

    private static String leerTextoObligatorio(
            Mensaje respuesta, String nombreCampo, int longitudMaxima) {
        String contenidoCampo = respuesta.getCampo(nombreCampo);
        if (contenidoCampo == null || contenidoCampo.trim().isEmpty()
                || contenidoCampo.codePointCount(0, contenidoCampo.length())
                > longitudMaxima) {
            throw new IllegalArgumentException(
                    "La respuesta de sesión contiene un campo ausente o inválido: "
                    + nombreCampo + ".");
        }
        return contenidoCampo;
    }

    private static long leerEnteroPositivo(
            Mensaje respuesta, String nombreCampo) {
        String textoNumero = leerTextoObligatorio(respuesta, nombreCampo, 19);
        if (!textoNumero.matches("[0-9]{1,19}")) {
            throw new IllegalArgumentException(
                    "La respuesta de sesión contiene un número inválido: "
                    + nombreCampo + ".");
        }
        try {
            long numeroRecibido = Long.parseLong(textoNumero);
            if (numeroRecibido <= 0) {
                throw new IllegalArgumentException(
                        "El campo de sesión debe ser mayor que cero: "
                        + nombreCampo + ".");
            }
            return numeroRecibido;
        } catch (NumberFormatException excepcion) {
            throw new IllegalArgumentException(
                    "El número de sesión está fuera del intervalo permitido: "
                    + nombreCampo + ".");
        }
    }
}
