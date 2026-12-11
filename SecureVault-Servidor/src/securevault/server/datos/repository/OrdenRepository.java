/**
 *
 * @author daniel
 */
package securevault.server.datos.repository;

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
import java.sql.Types;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import securevault.server.datos.ConexionBD;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DecisionOrden;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.DocumentosRespaldo;
import securevault.comun.dominio.EstadoOrden;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.Monto;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.dominio.UsuarioId;
import securevault.server.seguridad.CifradorDatosOrden;
import securevault.server.seguridad.CifradorDatosOrden.Campo;
import securevault.server.seguridad.VerificadorFirmasOrden;
import securevault.server.seguridad.ServicioBitacora;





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

        return registrarConDocumentos(solicitanteId, monto, beneficiario, descripcion,
                new DocumentosRespaldo(Collections.singletonList(documento)), firmaSolicitante);
    }

    public Folio registrarConDocumentos(
            UsuarioId solicitanteId, Monto monto, Beneficiario beneficiario,
            Descripcion descripcion, DocumentosRespaldo documentos, byte[] firmaSolicitante)
            throws SQLException, ExcepcionCifrado {

        Objects.requireNonNull(solicitanteId, "El solicitante es obligatorio.");
        Objects.requireNonNull(monto, "El monto es obligatorio.");
        Objects.requireNonNull(beneficiario, "El beneficiario es obligatorio.");
        Objects.requireNonNull(descripcion, "La descripción es obligatoria.");
        Objects.requireNonNull(documentos, "Los documentos de respaldo son obligatorios.");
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
                for (int indice = 0; indice < documentos.getCantidad(); indice++) {
                    guardarDocumento(conexion, folio, solicitanteId,
                            documentos.getDocumentos().get(indice), indice, documentos.getCantidad());
                }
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

    public boolean registrarDecisionPendiente(UsuarioId autorizadorId, Folio folio,
            DecisionOrden decision, byte[] firmaAutorizador, ServicioBitacora bitacora,
            ConfirmacionMfa confirmacion) throws SQLException, ExcepcionCifrado, GeneralSecurityException {
        Objects.requireNonNull(autorizadorId, "El autorizador es obligatorio.");
        Objects.requireNonNull(folio, "El folio es obligatorio.");
        Objects.requireNonNull(decision, "La decisión es obligatoria.");
        Objects.requireNonNull(bitacora, "La bitácora es obligatoria.");
        Objects.requireNonNull(confirmacion, "La confirmación MFA es obligatoria.");
        if (firmaAutorizador == null || firmaAutorizador.length < 256 || firmaAutorizador.length > 512) {
            throw new IllegalArgumentException("El tamaño de la firma del autorizador no es válido.");
        }
        byte[] copiaFirma = firmaAutorizador.clone();
        try {
            synchronized (bitacora) {
                try (Connection conexion = conexionBD.abrir()) {
                    conexion.setAutoCommit(false);
                    try {
                        Optional<UsuarioId> solicitante = bloquearOrdenPendiente(conexion, autorizadorId, folio);
                        if (!solicitante.isPresent()) {
                            conexion.rollback();
                            return false;
                        }
                        byte[] publicaAutorizador = bloquearLlavesDecision(
                                conexion, solicitante.get(), autorizadorId);
                        if (publicaAutorizador == null) {
                            conexion.rollback();
                            return false;
                        }
                        DetalleOrden detalle;
                        try {
                            Optional<DetalleOrden> encontrado = buscarDetalle(
                                    conexion, autorizadorId, folio, true, true);
                            if (!encontrado.isPresent()) {
                                conexion.rollback();
                                return false;
                            }
                            detalle = encontrado.get();
                            if (!new VerificadorFirmasOrden().verificarDecision(
                                    detalle, autorizadorId, decision, publicaAutorizador, copiaFirma)) {
                                throw new GeneralSecurityException("La firma de la decisión no es válida.");
                            }
                        } finally {
                            Arrays.fill(publicaAutorizador, (byte) 0);
                        }
                        confirmacion.confirmar(detalle);
                        guardarDecision(conexion, detalle, autorizadorId, decision, copiaFirma);
                        String accion = decision.getEstadoFinal() == EstadoOrden.AUTORIZADA
                                ? "AUTORIZAR_ORDEN" : "RECHAZAR_ORDEN";
                        bitacora.registrarEventoEnTransaccion(conexion,
                                autorizadorId.getIdentificadorUsuario(), accion, "EXITOSO",
                                "Orden resuelta. Folio: " + folio + ". Estado: "
                                        + decision.getEstadoFinal().name() + ".",
                                System.currentTimeMillis());
                        conexion.commit();
                        return true;
                    } catch (SQLException | ExcepcionCifrado | GeneralSecurityException
                            | RuntimeException | Error excepcion) {
                        try {
                            conexion.rollback();
                        } catch (SQLException falloRollback) {
                            excepcion.addSuppressed(falloRollback);
                        }
                        throw excepcion;
                    }
                }
            }
        } finally {
            Arrays.fill(copiaFirma, (byte) 0);
        }
    }

    public interface ConfirmacionMfa {
        void confirmar(DetalleOrden detalle) throws SQLException, GeneralSecurityException;
    }

    private static Optional<UsuarioId> bloquearOrdenPendiente(
            Connection conexion, UsuarioId autorizadorId, Folio folio) throws SQLException {
        String sql = "SELECT solicitante_id FROM ordenes WHERE orden_id = ? "
                + "AND estado = 'PENDIENTE' AND solicitante_id <> ? FOR UPDATE";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setLong(1, folio.getNumeroFolio());
            consulta.setLong(2, autorizadorId.getIdentificadorUsuario());
            try (ResultSet resultado = consulta.executeQuery()) {
                return resultado.next()
                        ? Optional.of(new UsuarioId(resultado.getLong("solicitante_id")))
                        : Optional.empty();
            }
        }
    }

    private static byte[] bloquearLlavesDecision(Connection conexion,
            UsuarioId solicitanteId, UsuarioId autorizadorId) throws SQLException, GeneralSecurityException {
        String sql = "SELECT usuario_id, llave_publica_rsa, activo FROM usuarios "
                + "WHERE usuario_id IN (?, ?) ORDER BY usuario_id ASC FOR UPDATE";
        byte[] publicaAutorizador = null;
        boolean solicitanteEncontrado = false;
        boolean devolverPublica = false;
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setLong(1, solicitanteId.getIdentificadorUsuario());
            consulta.setLong(2, autorizadorId.getIdentificadorUsuario());
            try (ResultSet resultado = consulta.executeQuery()) {
                while (resultado.next()) {
                    long usuarioId = resultado.getLong("usuario_id");
                    if (usuarioId == solicitanteId.getIdentificadorUsuario()) {
                        solicitanteEncontrado = true;
                    } else if (usuarioId == autorizadorId.getIdentificadorUsuario()
                            && resultado.getBoolean("activo")) {
                        publicaAutorizador = resultado.getBytes("llave_publica_rsa");
                    }
                }
            }
            if (!solicitanteEncontrado || publicaAutorizador == null) {
                return null;
            }
            if (publicaAutorizador.length == 0 || publicaAutorizador.length > 1024) {
                throw new GeneralSecurityException("La llave pública del autorizador tiene un tamaño inválido.");
            }
            devolverPublica = true;
            return publicaAutorizador;
        } finally {
            if (!devolverPublica && publicaAutorizador != null) {
                Arrays.fill(publicaAutorizador, (byte) 0);
            }
        }
    }

    private void guardarDecision(Connection conexion, DetalleOrden detalle, UsuarioId autorizadorId,
            DecisionOrden decision, byte[] firmaAutorizador) throws SQLException, ExcepcionCifrado {
        ResumenOrden resumen = detalle.getResumen();
        byte[] motivoCifrado = null;
        try {
            if (!decision.getMotivoDecision().isEmpty()) {
                motivoCifrado = cifrarTexto(resumen.getFolio(), resumen.getSolicitanteId(),
                        Campo.MOTIVO_DECISION, decision.getMotivoDecision());
            }
            String sql = "UPDATE ordenes SET autorizador_id = ?, estado = ?, firma_autorizador = ?, "
                    + "motivo_decision_cifrado = ?, fecha_decision = CURRENT_TIMESTAMP(3) "
                    + "WHERE orden_id = ? AND solicitante_id = ? AND estado = 'PENDIENTE'";
            try (PreparedStatement actualizacion = conexion.prepareStatement(sql)) {
                actualizacion.setLong(1, autorizadorId.getIdentificadorUsuario());
                actualizacion.setString(2, decision.getEstadoFinal().name());
                actualizacion.setBytes(3, firmaAutorizador);
                if (motivoCifrado == null) {
                    actualizacion.setNull(4, Types.VARBINARY);
                } else {
                    actualizacion.setBytes(4, motivoCifrado);
                }
                actualizacion.setLong(5, resumen.getFolio().getNumeroFolio());
                actualizacion.setLong(6, resumen.getSolicitanteId().getIdentificadorUsuario());
                if (actualizacion.executeUpdate() != 1) {
                    throw new SQLException("La orden dejó de estar disponible para registrar la decisión.");
                }
            }
        } finally {
            if (motivoCifrado != null) {
                Arrays.fill(motivoCifrado, (byte) 0);
            }
        }
    }

    public List<ResumenOrden> consultarPropias(
            UsuarioId solicitanteId, long folioPosterior, int limite)
            throws SQLException, ExcepcionCifrado {

        String sql = "SELECT o.orden_id, o.solicitante_id, u.nombre_usuario, o.monto_cifrado, "
                + "o.beneficiario_cifrado, o.descripcion_cifrada, o.estado, o.creada_en "
                + "FROM ordenes o JOIN usuarios u ON u.usuario_id = o.solicitante_id "
                + "WHERE o.solicitante_id = ? AND o.orden_id > ? "
                + "ORDER BY o.orden_id ASC LIMIT ?";
        return consultarResumenes(sql, solicitanteId, folioPosterior, limite);
    }

    public List<ResumenOrden> consultarPendientes(
            UsuarioId autorizadorId, long folioPosterior, int limite)
            throws SQLException, ExcepcionCifrado {

        String sql = "SELECT o.orden_id, o.solicitante_id, u.nombre_usuario, o.monto_cifrado, "
                + "o.beneficiario_cifrado, o.descripcion_cifrada, o.estado, o.creada_en "
                + "FROM ordenes o JOIN usuarios u ON u.usuario_id = o.solicitante_id "
                + "WHERE o.estado = 'PENDIENTE' "
                + "AND o.solicitante_id <> ? AND o.orden_id > ? "
                + "ORDER BY o.orden_id ASC LIMIT ?";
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

        try (Connection conexion = conexionBD.abrir()) {
            return buscarDetalle(conexion, usuarioId, folio, soloPendientes, false);
        }
    }

    private Optional<DetalleOrden> buscarDetalle(Connection conexion, UsuarioId usuarioId,
            Folio folio, boolean soloPendientes, boolean bloquear)
            throws SQLException, ExcepcionCifrado, GeneralSecurityException {
        int maximoDocumentoCifrado = DocumentoRespaldo.TAMANO_MAXIMO_BYTES + 28;
        String sql = "SELECT o.orden_id, o.solicitante_id, o.monto_cifrado, "
                + "o.beneficiario_cifrado, o.descripcion_cifrada, o.estado, o.creada_en, "
                + "o.firma_solicitante, u.nombre_usuario, u.llave_publica_rsa, d.documento_id, d.nombre_archivo_cifrado, "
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
                + " ORDER BY d.documento_id ASC LIMIT "
                + (DocumentosRespaldo.CANTIDAD_MAXIMA + 1)
                + (bloquear ? " FOR UPDATE" : "");

        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {

            consulta.setLong(1, folio.getNumeroFolio());
            consulta.setLong(2, usuarioId.getIdentificadorUsuario());

            try (ResultSet resultado = consulta.executeQuery()) {
                if (!resultado.next()) {
                    return Optional.empty();
                }

                return Optional.of(leerDetalle(resultado));
            }
        }
    }

    private DetalleOrden leerDetalle(ResultSet resultado)
            throws SQLException, ExcepcionCifrado, GeneralSecurityException {
        ResumenOrden resumen = leerResumen(resultado);
        Folio folio = resumen.getFolio();
        UsuarioId solicitanteId = resumen.getSolicitanteId();
        byte[] firmaSolicitante = resultado.getBytes("firma_solicitante");
        byte[] llavePublica = resultado.getBytes("llave_publica_rsa");
        try {
            if (firmaSolicitante == null || llavePublica == null) {
                throw new SQLException("El detalle no contiene la firma o la llave pública.");
            }
            List<DocumentoCifrado> filas = new ArrayList<>();
            long ultimoDocumentoId = 0;
            do {
                if (filas.size() == DocumentosRespaldo.CANTIDAD_MAXIMA) {
                    throw new ExcepcionCifrado("La orden contiene más de cinco documentos.");
                }
                long documentoId = resultado.getLong("documento_id");
                if (resultado.wasNull() || documentoId <= ultimoDocumentoId) {
                    throw new SQLException("La orden no tiene documentos válidos y ordenados.");
                }
                ultimoDocumentoId = documentoId;
                filas.add(new DocumentoCifrado(resultado));
            } while (resultado.next());

            List<DocumentoRespaldo> documentosLeidos = new ArrayList<>();
            for (int indice = 0; indice < filas.size(); indice++) {
                documentosLeidos.add(leerDocumento(filas.get(indice), folio,
                        solicitanteId, indice, filas.size()));
            }
            DocumentosRespaldo documentos = new DocumentosRespaldo(documentosLeidos);
            if (!new VerificadorFirmasOrden().verificarRegistroConDocumentos(solicitanteId,
                    resumen.getMonto(), resumen.getBeneficiario(), resumen.getDescripcion(),
                    documentos, llavePublica, firmaSolicitante)) {
                throw new ExcepcionCifrado("La firma de la orden almacenada no es válida.");
            }
            return DetalleOrden.conDocumentos(resumen, documentos, firmaSolicitante, llavePublica);
        } catch (IllegalArgumentException excepcion) {
            throw new SQLException("El detalle de la orden no cumple las validaciones.", excepcion);
        } finally {
            if (firmaSolicitante != null) { Arrays.fill(firmaSolicitante, (byte) 0); }
            if (llavePublica != null) { Arrays.fill(llavePublica, (byte) 0); }
        }
    }

    private DocumentoRespaldo leerDocumento(DocumentoCifrado fila, Folio folio,
            UsuarioId solicitanteId, int indice, int cantidad) throws SQLException, ExcepcionCifrado {
        String nombre = decodificarTexto(cifrador.descifrarCampoDocumento(
                folio, solicitanteId, Campo.DOCUMENTO_NOMBRE, indice, cantidad, fila.nombre));
        String tipoMime = decodificarTexto(cifrador.descifrarCampoDocumento(
                folio, solicitanteId, Campo.DOCUMENTO_TIPO_MIME, indice, cantidad, fila.tipoMime));
        byte[] contenido = cifrador.descifrarCampoDocumento(
                folio, solicitanteId, Campo.DOCUMENTO_CONTENIDO, indice, cantidad, fila.contenido);
        try {
            DocumentoRespaldo documento = new DocumentoRespaldo(nombre, tipoMime, contenido);
            byte[] hashCalculado = documento.getHashArchivo();
            try {
                if (!MessageDigest.isEqual(fila.hash, hashCalculado)) {
                    throw new ExcepcionCifrado("El hash de un documento almacenado no coincide.");
                }
            } finally {
                Arrays.fill(hashCalculado, (byte) 0);
            }
            return documento;
        } finally {
            Arrays.fill(contenido, (byte) 0);
        }
    }

    private static final class DocumentoCifrado {
        private final byte[] nombre;
        private final byte[] tipoMime;
        private final byte[] contenido;
        private final byte[] hash;

        private DocumentoCifrado(ResultSet resultado) throws SQLException {
            nombre = resultado.getBytes("nombre_archivo_cifrado");
            tipoMime = resultado.getBytes("tipo_mime_cifrado");
            contenido = resultado.getBytes("contenido_cifrado");
            hash = resultado.getBytes("hash_archivo");
            if (nombre == null || tipoMime == null || contenido == null
                    || hash == null || hash.length != 32) {
                throw new SQLException("Un documento está incompleto o supera el tamaño permitido.");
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
            String nombreSolicitante = resultado.getString("nombre_usuario");
            String estado = resultado.getString("estado");
            Timestamp creadaEn = resultado.getTimestamp("creada_en");
            if (estado == null || creadaEn == null || nombreSolicitante == null) {
                throw new SQLException("La orden no tiene estado, fecha de creación o solicitante.");
            }

            Monto monto = new Monto(descifrarTexto(resultado, "monto_cifrado",
                    folio, solicitanteId, Campo.MONTO));
            Beneficiario beneficiario = new Beneficiario(descifrarTexto(
                    resultado, "beneficiario_cifrado", folio, solicitanteId,
                    Campo.BENEFICIARIO));
            Descripcion descripcion = new Descripcion(descifrarTexto(
                    resultado, "descripcion_cifrada", folio, solicitanteId,
                    Campo.DESCRIPCION));

            return new ResumenOrden(folio, solicitanteId, nombreSolicitante, monto, beneficiario,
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
        return decodificarTexto(contenidoOriginal);
    }

    private static String decodificarTexto(byte[] contenidoOriginal) throws ExcepcionCifrado {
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
            DocumentoRespaldo documento, int indice, int cantidad)
            throws SQLException, ExcepcionCifrado {

        String sql = "INSERT INTO orden_documentos (orden_id, nombre_archivo_cifrado, "
                + "tipo_mime_cifrado, contenido_cifrado, hash_archivo) VALUES (?, ?, ?, ?, ?)";

        byte[] contenidoOriginal = documento.getContenidoArchivo();
        try (PreparedStatement insercion = conexion.prepareStatement(sql)) {
            insercion.setLong(1, folio.getNumeroFolio());
            insercion.setBytes(2, cifrarTextoDocumento(folio, solicitanteId,
                    Campo.DOCUMENTO_NOMBRE, indice, cantidad, documento.getNombreArchivo()));
            insercion.setBytes(3, cifrarTextoDocumento(folio, solicitanteId,
                    Campo.DOCUMENTO_TIPO_MIME, indice, cantidad, documento.getTipoMime()));
            insercion.setBytes(4, cifrador.cifrarCampoDocumento(
                    folio, solicitanteId, Campo.DOCUMENTO_CONTENIDO, indice, cantidad, contenidoOriginal));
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
        byte[] contenidoOriginal = codificarTexto(texto);
        try {
            return cifrador.cifrarCampo(folio, solicitanteId, campo, contenidoOriginal);
        } finally {
            Arrays.fill(contenidoOriginal, (byte) 0);
        }
    }

    private byte[] cifrarTextoDocumento(Folio folio, UsuarioId solicitanteId,
            Campo campo, int indice, int cantidad, String texto) throws ExcepcionCifrado {
        byte[] contenidoOriginal = codificarTexto(texto);
        try {
            return cifrador.cifrarCampoDocumento(
                    folio, solicitanteId, campo, indice, cantidad, contenidoOriginal);
        } finally {
            Arrays.fill(contenidoOriginal, (byte) 0);
        }
    }

    private static byte[] codificarTexto(String texto) {
        final ByteBuffer textoCodificado;
        try {
            textoCodificado = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(texto));
        } catch (CharacterCodingException excepcion) {
            throw new IllegalArgumentException(
                    "El texto de la orden contiene caracteres Unicode inválidos.", excepcion);
        }
        byte[] contenidoOriginal = new byte[textoCodificado.remaining()];
        textoCodificado.get(contenidoOriginal);
        if (textoCodificado.hasArray()) {
            Arrays.fill(textoCodificado.array(), (byte) 0);
        }
        return contenidoOriginal;
    }
}
