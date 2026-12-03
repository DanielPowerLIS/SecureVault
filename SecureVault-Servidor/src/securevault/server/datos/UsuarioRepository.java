package securevault.server.datos;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;

/**
 *
 * @author jdani
 */
public class UsuarioRepository {
    
    private static final String BUSCAR_POR_NOMBRE =
            "SELECT u.usuario_id, u.nombre_usuario, u.nombres, "
            + "r.codigo AS rol_codigo, "
            + "u.password_salt, u.password_hash, "
            + "u.password_iteraciones, u.secreto_totp_cifrado, u.activo "
            + "FROM usuarios u "
            + "JOIN roles r ON r.rol_id = u.rol_id "
            + "WHERE u.nombre_usuario = ?";

    private final ConexionBD conexionBD;

    public UsuarioRepository(ConexionBD conexionBD) {
        this.conexionBD = conexionBD;
    }

    public Optional<UsuarioAutenticacion> buscarPorNombreUsuario(
            String nombreUsuario) throws SQLException {

        try (Connection conexion = conexionBD.abrir();
             PreparedStatement consulta =
                     conexion.prepareStatement(BUSCAR_POR_NOMBRE)) {

            consulta.setString(1, nombreUsuario);

            try (ResultSet resultado = consulta.executeQuery()) {
                if (!resultado.next()) {
                    return Optional.empty();
                }

                UsuarioAutenticacion usuario =
                        new UsuarioAutenticacion(
                                resultado.getLong("usuario_id"),
                                resultado.getString("nombre_usuario"),
                                resultado.getString("nombres"),
                                resultado.getString("rol_codigo"),
                                resultado.getBytes("password_salt"),
                                resultado.getBytes("password_hash"),
                                resultado.getInt("password_iteraciones"),
                                resultado.getBytes("secreto_totp_cifrado"),
                                resultado.getBoolean("activo"));

                return Optional.of(usuario);
            }
        }
    }
}
