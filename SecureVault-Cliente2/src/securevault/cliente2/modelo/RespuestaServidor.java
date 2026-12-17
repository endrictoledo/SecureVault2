/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.cliente2.modelo;

/**
 *
 * @author endri
 */
public class RespuestaServidor {
    
    private boolean exito;
    private String codigo;
    private String mensaje;
    private Object datos;

    public RespuestaServidor() {
    }

    public RespuestaServidor(boolean exito, String codigo, String mensaje, Object datos) {
        this.exito = exito;
        this.codigo = codigo;
        this.mensaje = mensaje;
        this.datos = datos;
    }
    
    public static RespuestaServidor ok(String mensaje, Object datos) {
        return new RespuestaServidor(true, "200_OK", mensaje, datos);
    }

    public static RespuestaServidor error(String codigo, String mensaje) {
        return new RespuestaServidor(false, codigo, mensaje, null);
    }

    public boolean isExito() {
        return exito;
    }

    public void setExito(boolean exito) {
        this.exito = exito;
    }

    public String getCodigo() {
        return codigo;
    }

    public void setCodigo(String codigo) {
        this.codigo = codigo;
    }

    public String getMensaje() {
        return mensaje;
    }

    public void setMensaje(String mensaje) {
        this.mensaje = mensaje;
    }

    public Object getDatos() {
        return datos;
    }

    public void setDatos(Object datos) {
        this.datos = datos;
    }
    
    
}
