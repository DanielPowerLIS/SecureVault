package securevault.server.seguridad;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import securevault.server.datos.UsuarioAutenticacion;
import securevault.server.datos.UsuarioRepository;

/** Verifica el primer factor del inicio de sesión: la contraseña. */
public final class ServicioAutenticacion {

    private final UsuarioRepository usuarios;
    private final VerificadorContrasena verificadorContrasena;

    public ServicioAutenticacion(
            UsuarioRepository usuarios,
            VerificadorContrasena verificadorContrasena) {
        this.usuarios = Objects.requireNonNull(usuarios);
        this.verificadorContrasena =
                Objects.requireNonNull(verificadorContrasena);
    }

    /**
     * Verifica la contraseña y devuelve solo la identidad mínima necesaria
     * para iniciar el segundo factor. Consume y limpia la contraseña recibida.
     */
    public Optional<UsuarioAutenticado> verificarContrasena(
            String nombreUsuario,
            char[] contrasena)
            throws SQLException, GeneralSecurityException {

        Objects.requireNonNull(contrasena, "La contraseña es obligatoria");
        byte[] salt = null;
        byte[] hash = null;

        try {
            if (nombreUsuario == null || nombreUsuario.trim().isEmpty()) {
                return Optional.empty();
            }

            Optional<UsuarioAutenticacion> encontrado =
                    usuarios.buscarPorNombreUsuario(nombreUsuario.trim());
            if (!encontrado.isPresent()) {
                return Optional.empty();
            }

            UsuarioAutenticacion usuario = encontrado.get();
            if (!usuario.isActivo()) {
                return Optional.empty();
            }

            salt = usuario.getPasswordSalt();
            hash = usuario.getPasswordHash();
            boolean valida = verificadorContrasena.verificar(
                    contrasena,
                    salt,
                    hash,
                    usuario.getPasswordIteraciones());

            if (!valida) {
                return Optional.empty();
            }

            return Optional.of(new UsuarioAutenticado(
                    usuario.getUsuarioId(),
                    usuario.getNombreUsuario(),
                    usuario.getRolCodigo()));
        } finally {
            Arrays.fill(contrasena, '\0');
            limpiar(salt);
            limpiar(hash);
        }
    }

    private static void limpiar(byte[] datos) {
        if (datos != null) {
            Arrays.fill(datos, (byte) 0);
        }
    }
}
