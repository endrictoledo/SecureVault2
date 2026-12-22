/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente2.modelo;

/**
 * Modelo visual de una orden recibida desde el Core (LISTAR_ORDENES) para
 * mostrarla en las tablas (TableView) del Cliente JavaFX.
 */
/**
 *
 * @author endri
 */
public final class OrdenResumenCliente {

    private final long idOrden;
    private final String monto;
    private final String beneficiario;
    private final String descripcion;
    private final String documentoRespaldo;
    private final String usernameSolicitante;
    private final String firmaSolicitante;
    private final String estado;
    private final String fechaCreacion;
    private final boolean firmaSolicitanteValida;

    // Constructor existente (deja firmaSolicitanteValida = true por defecto)
    public OrdenResumenCliente(long idOrden, String monto, String beneficiario, String descripcion,String documentoRespaldo, String usernameSolicitante, String firmaSolicitante,
            String estado, String fechaCreacion) {
        this(idOrden, monto, beneficiario, descripcion, documentoRespaldo,
                usernameSolicitante, firmaSolicitante, estado, fechaCreacion, true);
    }

// Constructor completo usado por LISTAR_ORDENES del Autorizador
    public OrdenResumenCliente(long idOrden, String monto, String beneficiario, String descripcion,String documentoRespaldo, String usernameSolicitante, String firmaSolicitante,
            String estado, String fechaCreacion, boolean firmaSolicitanteValida) {
        this.idOrden = idOrden;
        this.monto = monto;
        this.beneficiario = beneficiario;
        this.descripcion = descripcion;
        this.documentoRespaldo = documentoRespaldo;
        this.usernameSolicitante = usernameSolicitante;
        this.firmaSolicitante = firmaSolicitante;
        this.estado = estado;
        this.fechaCreacion = fechaCreacion;
        this.firmaSolicitanteValida = firmaSolicitanteValida;
    }

    public boolean isFirmaSolicitanteValida() {
        return firmaSolicitanteValida;
    }

    public long getIdOrden() {
        return idOrden;
    }

    public String getMonto() {
        return monto;
    }

    public String getBeneficiario() {
        return beneficiario;
    }

    public String getDescripcion() {
        return descripcion;
    }

    public String getDocumentoRespaldo() {
        return documentoRespaldo;
    }

    public String getUsernameSolicitante() {
        return usernameSolicitante;
    }

    public String getFirmaSolicitante() {
        return firmaSolicitante;
    }

    public String getEstado() {
        return estado;
    }

    public String getFechaCreacion() {
        return fechaCreacion;
    }
}
