/**
 *
 * @author daniel
 */
package securevault.server.datos.repository;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import securevault.server.datos.ConexionBD;





public class TokenRevocadoRepository {
    private final ConexionBD conexionBD;

    public TokenRevocadoRepository(ConexionBD conexionBD) {
        this.conexionBD = conexionBD;
    }

    public boolean estaRevocado(String jti) throws SQLException {
        validarJti(jti);

        String sql =
                "SELECT 1 FROM tokens_revocados WHERE jti = ?";

        try (Connection conexion = conexionBD.abrir();
             PreparedStatement consulta = conexion.prepareStatement(sql)) {

            consulta.setString(1, jti);

            try (ResultSet resultado = consulta.executeQuery()) {
                return resultado.next();
            }
        }
    }

    public void registrarRevocacion(
            String jti,
            long usuarioId,
            long emitidoEnMs,
            long expiraEnMs,
            String motivo) throws SQLException {

        validarJti(jti);

        if (usuarioId <= 0) {
            throw new IllegalArgumentException("El usuarioId debe ser positivo.");
        }

        if (expiraEnMs <= emitidoEnMs) {
            throw new IllegalArgumentException(
                    "La expiración debe ser posterior a la emisión.");
        }

        String sql =
                "INSERT INTO tokens_revocados "
                + "(jti, usuario_id, emitido_en_ms, expira_en_ms, motivo) "
                + "VALUES (?, ?, ?, ?, ?)";

        try (Connection conexion = conexionBD.abrir();
             PreparedStatement insercion = conexion.prepareStatement(sql)) {

            insercion.setString(1, jti);
            insercion.setLong(2, usuarioId);
            insercion.setLong(3, emitidoEnMs);
            insercion.setLong(4, expiraEnMs);
            insercion.setString(5, motivo);

            insercion.executeUpdate();
        }
    }

    private void validarJti(String jti) {
        if (jti == null || jti.trim().isEmpty()) {
            throw new IllegalArgumentException("El jti no puede estar vacío.");
        }
    }
}
