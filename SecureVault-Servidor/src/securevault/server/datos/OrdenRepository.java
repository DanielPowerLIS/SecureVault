package securevault.server.datos;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.EstadoOrden;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.Monto;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.dominio.UsuarioId;
import securevault.server.seguridad.CifradorDatosOrden;
import securevault.server.seguridad.CifradorDatosOrden.Campo;
import securevault.server.seguridad.VerificadorFirmaOrden;

/**
 *
 * @author adair
 */
public final class OrdenRepository {

    public static final int MAXIMO_ORDENES_POR_PAGINA = 8;

    private final ConexionBD conexionBD;
    private final CifradorDatosOrden cifrador;

    public OrdenRepository(ConexionBD conexionBD, CifradorDatosOrden cifrador) {
        this.conexionBD = Objects.requireNonNull(conexionBD);
        this.cifrador = Objects.requireNonNull(cifrador);
    }

    public Folio registrar(
            UsuarioId solicitanteId,
            Monto monto,
            Beneficiario beneficiario,
            Descripcion descripcion,
            DocumentoRespaldo documento,
            byte[] firmaSolicitante) throws SQLException, ExcepcionCifrado {

        Objects.requireNonNull(solicitanteId, "El solicitante es obligatorio.");
        Objects.requireNonNull(monto, "El monto es obligatorio.");
        Objects.requireNonNull(beneficiario, "El beneficiario es obligatorio.");
        Objects.requireNonNull(descripcion, "La descripción es obligatoria.");
        Objects.requireNonNull(documento, "El documento de respaldo es obligatorio.");
        if (firmaSolicitante == null
                || firmaSolicitante.length < 256 || firmaSolicitante.length > 512) {
            throw new IllegalArgumentException(
                    "El tamaño de la firma del solicitante no es válido.");
        }

        byte[] copiaFirma = firmaSolicitante.clone();
        try (Connection conexion = conexionBD.abrir()) {
            conexion.setAutoCommit(false);

            try {
                Folio folio = reservarFolio(conexion, solicitanteId, copiaFirma);
                guardarDatosOrden(conexion, folio, solicitanteId,
                        monto, beneficiario, descripcion);
                guardarDocumento(conexion, folio, solicitanteId, documento);
                conexion.commit();
                return folio;
            } catch (SQLException | ExcepcionCifrado | RuntimeException | Error excepcion) {
                try {
                    conexion.rollback();
                } catch (SQLException excepcionRollback) {
                    excepcion.addSuppressed(excepcionRollback);
                }
                throw excepcion;
            }
        } finally {
            Arrays.fill(copiaFirma, (byte) 0);
        }
    }

    public List<ResumenOrden> consultarPropias(
            UsuarioId solicitanteId, long folioPosterior, int limite)
            throws SQLException, ExcepcionCifrado {

        String sql = "SELECT orden_id, solicitante_id, monto_cifrado, "
                + "beneficiario_cifrado, descripcion_cifrada, estado, creada_en "
                + "FROM ordenes WHERE solicitante_id = ? AND orden_id > ? "
                + "ORDER BY orden_id ASC LIMIT ?";
        return consultarResumenes(sql, solicitanteId, folioPosterior, limite);
    }

    public List<ResumenOrden> consultarPendientes(
            UsuarioId autorizadorId, long folioPosterior, int limite)
            throws SQLException, ExcepcionCifrado {

        String sql = "SELECT orden_id, solicitante_id, monto_cifrado, "
                + "beneficiario_cifrado, descripcion_cifrada, estado, creada_en "
                + "FROM ordenes WHERE estado = 'PENDIENTE' "
                + "AND solicitante_id <> ? AND orden_id > ? "
                + "ORDER BY orden_id ASC LIMIT ?";
        return consultarResumenes(sql, autorizadorId, folioPosterior, limite);
    }

    public Optional<DetalleOrden> buscarDetallePropio(
            UsuarioId solicitanteId, Folio folio)
            throws SQLException, ExcepcionCifrado, GeneralSecurityException {

        return buscarDetalle(solicitanteId, folio, false);
    }

    public Optional<DetalleOrden> buscarDetallePendiente(
            UsuarioId autorizadorId, Folio folio)
            throws SQLException, ExcepcionCifrado, GeneralSecurityException {

        return buscarDetalle(autorizadorId, folio, true);
    }

    private Optional<DetalleOrden> buscarDetalle(
            UsuarioId usuarioId, Folio folio, boolean soloPendientes)
            throws SQLException, ExcepcionCifrado, GeneralSecurityException {

        Objects.requireNonNull(usuarioId, "El usuario es obligatorio.");
        Objects.requireNonNull(folio, "El folio es obligatorio.");

        int maximoDocumentoCifrado = DocumentoRespaldo.TAMANO_MAXIMO_BYTES + 28;
        String sql = "SELECT o.orden_id, o.solicitante_id, o.monto_cifrado, "
                + "o.beneficiario_cifrado, o.descripcion_cifrada, o.estado, o.creada_en, "
                + "o.firma_solicitante, u.llave_publica_rsa, d.nombre_archivo_cifrado, "
                + "d.tipo_mime_cifrado, d.hash_archivo, "
                + "CASE WHEN OCTET_LENGTH(d.contenido_cifrado) BETWEEN 29 AND "
                + maximoDocumentoCifrado + " THEN d.contenido_cifrado ELSE NULL END "
                + "AS contenido_cifrado "
                + "FROM ordenes o "
                + "JOIN usuarios u ON u.usuario_id = o.solicitante_id "
                + "LEFT JOIN orden_documentos d ON d.orden_id = o.orden_id "
                + (soloPendientes
                    ? "WHERE o.orden_id = ? AND o.solicitante_id <> ? AND o.estado = 'PENDIENTE'"
                    : "WHERE o.orden_id = ? AND o.solicitante_id = ?")
                + " LIMIT 2";

        try (Connection conexion = conexionBD.abrir();
             PreparedStatement consulta = conexion.prepareStatement(sql)) {

            consulta.setLong(1, folio.getNumeroFolio());
            consulta.setLong(2, usuarioId.getIdentificadorUsuario());

            try (ResultSet resultado = consulta.executeQuery()) {
                if (!resultado.next()) {
                    return Optional.empty();
                }

                DetalleOrden detalle = leerDetalle(resultado);
                if (resultado.next()) {
                    throw new SQLException("La orden contiene más de un documento de respaldo.");
                }
                return Optional.of(detalle);
            }
        }
    }

    private DetalleOrden leerDetalle(ResultSet resultado)
            throws SQLException, ExcepcionCifrado, GeneralSecurityException {

        ResumenOrden resumen = leerResumen(resultado);
        Folio folio = resumen.getFolio();
        UsuarioId solicitanteId = resumen.getSolicitanteId();
        String nombreArchivo = descifrarTexto(resultado, "nombre_archivo_cifrado",
                folio, solicitanteId, Campo.DOCUMENTO_NOMBRE);
        String tipoMime = descifrarTexto(resultado, "tipo_mime_cifrado",
                folio, solicitanteId, Campo.DOCUMENTO_TIPO_MIME);
        byte[] documentoCifrado = resultado.getBytes("contenido_cifrado");
        byte[] hashAlmacenado = resultado.getBytes("hash_archivo");
        byte[] firmaSolicitante = resultado.getBytes("firma_solicitante");
        byte[] llavePublica = resultado.getBytes("llave_publica_rsa");
        byte[] documentoOriginal = null;

        try {
            if (documentoCifrado == null || hashAlmacenado == null
                    || hashAlmacenado.length != 32 || firmaSolicitante == null
                    || llavePublica == null) {
                throw new SQLException(
                        "El detalle de la orden está incompleto o el documento supera el límite.");
            }

            documentoOriginal = cifrador.descifrarCampo(folio, solicitanteId,
                    Campo.DOCUMENTO_CONTENIDO, documentoCifrado);
            DocumentoRespaldo documento = new DocumentoRespaldo(
                    nombreArchivo, tipoMime, documentoOriginal);

            if (!MessageDigest.isEqual(hashAlmacenado, documento.getHashArchivo())) {
                throw new ExcepcionCifrado("El hash del documento almacenado no coincide.");
            }
            if (!new VerificadorFirmaOrden().verificarRegistro(solicitanteId,
                    resumen.getMonto(), resumen.getBeneficiario(), resumen.getDescripcion(),
                    documento, llavePublica, firmaSolicitante)) {
                throw new ExcepcionCifrado("La firma de la orden almacenada no es válida.");
            }

            return new DetalleOrden(resumen, documento, firmaSolicitante, llavePublica);
        } catch (IllegalArgumentException excepcion) {
            throw new SQLException("El detalle de la orden no cumple las validaciones.",
                    excepcion);
        } finally {
            if (documentoOriginal != null) {
                Arrays.fill(documentoOriginal, (byte) 0);
            }
            if (firmaSolicitante != null) {
                Arrays.fill(firmaSolicitante, (byte) 0);
            }
            if (llavePublica != null) {
                Arrays.fill(llavePublica, (byte) 0);
            }
        }
    }

    private List<ResumenOrden> consultarResumenes(
            String sql, UsuarioId usuarioId, long folioPosterior, int limite)
            throws SQLException, ExcepcionCifrado {

        Objects.requireNonNull(usuarioId, "El usuario es obligatorio.");
        if (folioPosterior < 0) {
            throw new IllegalArgumentException("El folio de paginación no puede ser negativo.");
        }
        if (limite < 1 || limite > MAXIMO_ORDENES_POR_PAGINA) {
            throw new IllegalArgumentException("La consulta admite entre 1 y 8 órdenes.");
        }

        List<ResumenOrden> resumenes = new ArrayList<>();
        try (Connection conexion = conexionBD.abrir();
             PreparedStatement consulta = conexion.prepareStatement(sql)) {

            consulta.setLong(1, usuarioId.getIdentificadorUsuario());
            consulta.setLong(2, folioPosterior);
            consulta.setInt(3, limite);

            try (ResultSet resultado = consulta.executeQuery()) {
                while (resultado.next()) {
                    resumenes.add(leerResumen(resultado));
                }
            }
        }
        return Collections.unmodifiableList(resumenes);
    }

    private ResumenOrden leerResumen(ResultSet resultado)
            throws SQLException, ExcepcionCifrado {

        try {
            Folio folio = new Folio(resultado.getLong("orden_id"));
            UsuarioId solicitanteId = new UsuarioId(resultado.getLong("solicitante_id"));
            String estado = resultado.getString("estado");
            Timestamp creadaEn = resultado.getTimestamp("creada_en");
            if (estado == null || creadaEn == null) {
                throw new SQLException("La orden no tiene estado o fecha de creación.");
            }

            Monto monto = new Monto(descifrarTexto(resultado, "monto_cifrado",
                    folio, solicitanteId, Campo.MONTO));
            Beneficiario beneficiario = new Beneficiario(descifrarTexto(
                    resultado, "beneficiario_cifrado", folio, solicitanteId,
                    Campo.BENEFICIARIO));
            Descripcion descripcion = new Descripcion(descifrarTexto(
                    resultado, "descripcion_cifrada", folio, solicitanteId,
                    Campo.DESCRIPCION));

            return new ResumenOrden(folio, solicitanteId, monto, beneficiario,
                    descripcion, EstadoOrden.valueOf(estado), creadaEn.getTime());
        } catch (IllegalArgumentException excepcion) {
            throw new SQLException(
                    "Los datos recuperados de la orden no cumplen las validaciones.",
                    excepcion);
        }
    }

    private String descifrarTexto(
            ResultSet resultado,
            String nombreColumna,
            Folio folio,
            UsuarioId solicitanteId,
            Campo campo) throws SQLException, ExcepcionCifrado {

        byte[] contenidoCifrado = resultado.getBytes(nombreColumna);
        if (contenidoCifrado == null) {
            throw new SQLException("Falta un campo cifrado obligatorio de la orden.");
        }

        byte[] contenidoOriginal = cifrador.descifrarCampo(
                folio, solicitanteId, campo, contenidoCifrado);
        CharBuffer texto = null;
        try {
            texto = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(contenidoOriginal));
            return texto.toString();
        } catch (CharacterCodingException excepcion) {
            throw new ExcepcionCifrado(
                    "Un campo descifrado de la orden no contiene texto UTF-8 válido.",
                    excepcion);
        } finally {
            Arrays.fill(contenidoOriginal, (byte) 0);
            if (texto != null && texto.hasArray()) {
                Arrays.fill(texto.array(), '\0');
            }
        }
    }

    private static Folio reservarFolio(
            Connection conexion, UsuarioId solicitanteId, byte[] firmaSolicitante)
            throws SQLException {

        String sql = "INSERT INTO ordenes (solicitante_id, monto_cifrado, "
                + "beneficiario_cifrado, descripcion_cifrada, estado, firma_solicitante) "
                + "SELECT usuario_id, X'', X'', X'', 'PENDIENTE', ? "
                + "FROM usuarios WHERE usuario_id = ? AND activo = 1";

        try (PreparedStatement insercion = conexion.prepareStatement(
                sql, Statement.RETURN_GENERATED_KEYS)) {
            insercion.setBytes(1, firmaSolicitante);
            insercion.setLong(2, solicitanteId.getIdentificadorUsuario());

            if (insercion.executeUpdate() != 1) {
                throw new SQLException(
                        "No se pudo registrar la orden para un solicitante activo.");
            }

            try (ResultSet resultado = insercion.getGeneratedKeys()) {
                if (!resultado.next()) {
                    throw new SQLException("MySQL no devolvió el folio de la orden.");
                }
                long numeroFolio = resultado.getLong(1);
                if (resultado.wasNull() || numeroFolio <= 0 || resultado.next()) {
                    throw new SQLException("El folio generado no es válido.");
                }
                return new Folio(numeroFolio);
            }
        }
    }

    private void guardarDatosOrden(
            Connection conexion,
            Folio folio,
            UsuarioId solicitanteId,
            Monto monto,
            Beneficiario beneficiario,
            Descripcion descripcion) throws SQLException, ExcepcionCifrado {

        String sql = "UPDATE ordenes SET monto_cifrado = ?, "
                + "beneficiario_cifrado = ?, descripcion_cifrada = ? "
                + "WHERE orden_id = ? AND solicitante_id = ?";

        try (PreparedStatement actualizacion = conexion.prepareStatement(sql)) {
            actualizacion.setBytes(1, cifrarTexto(folio, solicitanteId,
                    Campo.MONTO, monto.getImporte().toPlainString()));
            actualizacion.setBytes(2, cifrarTexto(folio, solicitanteId,
                    Campo.BENEFICIARIO, beneficiario.getNombreBeneficiario()));
            actualizacion.setBytes(3, cifrarTexto(folio, solicitanteId,
                    Campo.DESCRIPCION, descripcion.getDetalleOperacion()));
            actualizacion.setLong(4, folio.getNumeroFolio());
            actualizacion.setLong(5, solicitanteId.getIdentificadorUsuario());

            if (actualizacion.executeUpdate() != 1) {
                throw new SQLException("No se pudieron guardar los datos de la orden.");
            }
        }
    }

    private void guardarDocumento(
            Connection conexion,
            Folio folio,
            UsuarioId solicitanteId,
            DocumentoRespaldo documento) throws SQLException, ExcepcionCifrado {

        String sql = "INSERT INTO orden_documentos (orden_id, nombre_archivo_cifrado, "
                + "tipo_mime_cifrado, contenido_cifrado, hash_archivo) VALUES (?, ?, ?, ?, ?)";

        byte[] contenidoOriginal = documento.getContenidoArchivo();
        try (PreparedStatement insercion = conexion.prepareStatement(sql)) {
            insercion.setLong(1, folio.getNumeroFolio());
            insercion.setBytes(2, cifrarTexto(folio, solicitanteId,
                    Campo.DOCUMENTO_NOMBRE, documento.getNombreArchivo()));
            insercion.setBytes(3, cifrarTexto(folio, solicitanteId,
                    Campo.DOCUMENTO_TIPO_MIME, documento.getTipoMime()));
            insercion.setBytes(4, cifrador.cifrarCampo(
                    folio, solicitanteId, Campo.DOCUMENTO_CONTENIDO, contenidoOriginal));
            insercion.setBytes(5, documento.getHashArchivo());

            if (insercion.executeUpdate() != 1) {
                throw new SQLException("No se pudo guardar el documento de respaldo.");
            }
        } finally {
            Arrays.fill(contenidoOriginal, (byte) 0);
        }
    }

    private byte[] cifrarTexto(
            Folio folio, UsuarioId solicitanteId, Campo campo, String texto)
            throws ExcepcionCifrado {

        final ByteBuffer textoCodificado;
        try {
            textoCodificado = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(texto));
        } catch (CharacterCodingException excepcion) {
            throw new IllegalArgumentException(
                    "El texto de la orden contiene caracteres Unicode inválidos.",
                    excepcion);
        }

        byte[] contenidoOriginal = new byte[textoCodificado.remaining()];
        textoCodificado.get(contenidoOriginal);
        try {
            return cifrador.cifrarCampo(folio, solicitanteId, campo, contenidoOriginal);
        } finally {
            Arrays.fill(contenidoOriginal, (byte) 0);
            if (textoCodificado.hasArray()) {
                Arrays.fill(textoCodificado.array(), (byte) 0);
            }
        }
    }
}
