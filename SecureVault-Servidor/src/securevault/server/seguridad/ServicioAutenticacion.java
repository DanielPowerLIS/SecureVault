package securevault.server.seguridad;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.server.datos.UsuarioAutenticacion;
import securevault.server.datos.UsuarioRepository;

public final class ServicioAutenticacion {

    private final UsuarioRepository usuarios;
    private final VerificadorContrasena verificadorContrasena;
    private final ServicioTotp servicioTotp;

    public ServicioAutenticacion(
            UsuarioRepository usuarios,
            VerificadorContrasena verificadorContrasena,
            ServicioTotp servicioTotp) {
        this.usuarios = Objects.requireNonNull(usuarios);
        this.verificadorContrasena =
                Objects.requireNonNull(verificadorContrasena);
        this.servicioTotp = Objects.requireNonNull(servicioTotp);
    }

    public Optional<UsuarioAutenticado> autenticar(
            String nombreUsuario,
            char[] contrasena,
            String codigoMfa)
            throws SQLException, GeneralSecurityException, ExcepcionCifrado {

        Objects.requireNonNull(contrasena, "La contraseña es obligatoria");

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

            boolean contrasenaValida = verificadorContrasena.verificar(
                    contrasena,
                    usuario.getPasswordSalt(),
                    usuario.getPasswordHash(),
                    usuario.getPasswordIteraciones());

            if (!contrasenaValida) {
                return Optional.empty();
            }

            boolean mfaValido = servicioTotp.validar(
                    codigoMfa,
                    usuario.getSecretoTotpCifrado(),
                    System.currentTimeMillis());

            if (!mfaValido) {
                return Optional.empty();
            }

            return Optional.of(new UsuarioAutenticado(
                    usuario.getUsuarioId(),
                    usuario.getNombreUsuario(),
                    usuario.getRolCodigo()));
        } finally {
            Arrays.fill(contrasena, '\0');
        }
    }
}
